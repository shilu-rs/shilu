"""Bounded tabular decoding, schema previews and read-time calculations."""

from __future__ import annotations

import csv
import json
import re
import struct
import tempfile
from collections import Counter
from contextlib import closing
from decimal import Decimal, InvalidOperation, localcontext
from pathlib import Path

from .streams import (
    MEMBER,
    MIB,
    SHEET,
    Boundary,
    Corrupt,
    archive,
    lines,
    relations,
    verify,
    xml,
)

DATASETS = {".parquet", ".sqlite"}
TABLES = {".csv", ".tsv", ".jsonl", ".xlsx", ".xlsm", ".xls"} | DATASETS
MAX_COLUMNS = 16384
CARD_BYTES = 64 * 1024


def _strings(z, data, offsets):
    """Anonymous per-invocation spill for random access to shared strings."""
    if "xl/sharedStrings.xml" not in z.NameToInfo:
        return
    active = False
    for op, tag, value in xml(z, "xl/sharedStrings.xml"):
        if tag == "si" and op == "+":
            start = data.tell()
        elif tag == "t":
            active = op == "+"
        elif active and op == "=":
            data.write(value.encode())
        elif tag == "si" and op == "-":
            length = data.tell() - start
            if length > 256 * 1024 or offsets.tell() > 128 * MIB:
                raise Boundary("cell_limit")
            offsets.write(struct.pack("<QI", start, length))


class FormulaCell(str):
    """String-compatible value with the literal expression and cache provenance."""

    __slots__ = ("cached", "error", "formula", "shared")

    def __new__(cls, formula, cached, shared, error):
        cell = super().__new__(cls, cached if cached is not None else formula)
        cell.formula, cell.cached = formula, cached
        cell.shared, cell.error = shared, error
        return cell

    def __getnewargs__(self):
        return self.formula, self.cached, self.shared, self.error


def _required(cell):
    if isinstance(cell, FormulaCell):
        if cell.cached is None:
            raise ValueError("formula has no cached value")
        if cell.error:
            raise ValueError("formula cached an error")
    return cell


def _cell(kind, value, data, offsets):
    if not value:
        return ""
    if kind == "s":
        if not value.isdecimal() or len(value) > 9:
            raise Corrupt("invalid_shared_string")
        offsets.seek(int(value) * 12)
        raw = offsets.read(12)
        if len(raw) != 12:
            raise Corrupt("invalid_shared_string")
        start, n = struct.unpack("<QI", raw)
        data.seek(start)
        return data.read(n).decode()
    if kind == "b":
        return "True" if value == "1" else "False"
    return value


def _rows(z, member, data, offsets):
    row = field = None
    in_cell = False
    number = 0
    for op, tag, item in xml(z, member):
        if op == "+" and tag == "row":
            raw = item.get("r", str(number + 1))
            if row is not None or not raw.isdecimal() or len(raw) > 10 or int(raw) <= number:
                raise Corrupt("invalid_row")
            number = int(raw)
            row, size = [], 0
        elif op == "+" and tag == "c":
            if row is None or in_cell:
                raise Corrupt("invalid_cell")
            in_cell = True
            kind = item.get("t", "n")
            col = 0
            for c in re.match("[A-Za-z]*", item.get("r", ""))[0].upper():
                col = col * 26 + ord(c) - 64
                if col > MAX_COLUMNS:
                    raise Boundary("width_limit")
            if col and col <= len(row):
                raise Corrupt("invalid_column")
            row.extend([""] * (col - len(row) - 1))
            value = formula = ""
            has_formula = has_value = False
            shared = None
        elif in_cell and tag in ("v", "t", "f"):
            field = tag if op == "+" else None
            if field == "f":
                has_formula, shared = True, item.get("si")
            elif field == "v":
                has_value = True
        elif op == "=" and field:
            if field == "f":
                formula += item
            else:
                value += item
            if len(value) + len(formula) > 262144:
                raise Boundary("cell_limit")
        elif op == "-" and tag == "c":
            field, in_cell = None, False
            cell = _cell(kind, value, data, offsets)
            if has_formula:
                cached = cell if value or (kind == "str" and has_value) else None
                cell = FormulaCell("=" + formula, cached, shared, kind == "e")
                size += len(formula) + len(shared or "") + 1
            size += len(cell)
            if size > 512 * 1024 or len(row) >= MAX_COLUMNS:
                raise Boundary("width_limit")
            row.append(cell)
        elif op == "-" and tag == "row":
            yield number, row
            row = None


def _csv(stream, ext, issues):
    def source():
        for line in lines(stream):
            if "\0" in line:
                issues.add("csv_nul_bytes")
                line = line.replace("\0", "")
            if len(line) > 524288 or line.count(delimiter) > MAX_COLUMNS:
                raise Boundary("width_limit")
            yield line

    delimiter = "\t" if ext == ".tsv" else ","
    reader = csv.reader(source(), delimiter=delimiter, strict=True)
    for number, row in enumerate(reader, 1):
        if len(row) > MAX_COLUMNS:
            raise Boundary("width_limit")
        yield number, row


def _jsonl(stream):
    keys = []
    for index, raw in enumerate(lines(stream), 1):
        if not raw.strip():
            continue
        if len(raw) > 65536:
            raise Boundary("width_limit")
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise Corrupt("invalid_record")
        if not keys:
            keys = list(obj)
            yield 0, keys
        if obj.keys() != set(keys):
            raise Boundary("heterogeneous_records")
        yield index, [str(obj[key]) if obj[key] is not None else "" for key in keys]


def _parquet_rows(relation, engine):
    try:
        yield from _values(relation.columns, iter(relation.fetchone, None))
    except engine.Error as exc:
        # Readers can fail lazily, outside the scope of the sheet generator.
        raise Boundary("parquet_read_limit_or_error") from exc


def _values(header, records):
    if len(header) > 512 or sum(map(len, header)) > 65536:
        raise Boundary("width_limit")
    yield 0, list(header)
    for n, values in enumerate(records, 1):
        row, size = [], 0
        for value in values:
            if isinstance(value, bytes):
                raise Boundary("binary_column")
            text = "" if value is None else str(value)
            size += len(text)
            if len(text) > 262144 or size > 524288:
                raise Boundary("width_limit")
            row.append(text)
        yield n, row


def _sqlite(path, issues):
    try:
        import sqlite3
    except ImportError as exc:
        raise Boundary("sqlite_unavailable") from exc
    if not hasattr(sqlite3.Connection, "setlimit") or sqlite3.sqlite_version_info < (3, 37):
        raise Boundary("sqlite_unavailable")

    def rows(db, identifier):
        try:
            cursor = db.execute(f"SELECT * FROM main.{identifier} NOT INDEXED")
            yield from _values([c[0] for c in cursor.description], cursor)
        except sqlite3.DataError as exc:
            raise Boundary("sqlite_limit") from exc
        except sqlite3.Error as exc:
            raise Corrupt("invalid_sqlite") from exc

    def authorize(action, arg, column, database, source):
        if action == sqlite3.SQLITE_SELECT or (
            action == sqlite3.SQLITE_READ and database == "main" and not source
        ):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_PRAGMA and arg in {"table_list", "table_xinfo"}:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MIB)
            db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 512)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA cache_size=-1024")
            db.execute("PRAGMA mmap_size=0")
            db.set_authorizer(authorize)
            names = []
            for _, name, kind, *_ in db.execute("PRAGMA main.table_list"):
                if name.lower().startswith("sqlite_"):
                    continue
                if kind != "table":
                    issues.add("sqlite_non_table_skipped")
                    continue
                if len(names) >= 1024 or len(name) > 255:
                    raise Boundary("schema_limit")
                names.append(name)
            readable = False
            for name in sorted(names):
                # Only catalog identifiers need quoting. No user predicate enters SQL.
                identifier = '"' + name.replace('"', '""') + '"'
                if any(r[6] for r in db.execute(f"PRAGMA main.table_xinfo({identifier})")):
                    issues.add("sqlite_generated_skipped")
                    continue
                readable = True
                yield name, rows(db, identifier), False
            if not readable:
                raise Boundary("no_tables")
    except sqlite3.DataError as exc:
        raise Boundary("sqlite_limit") from exc
    except sqlite3.Error as exc:
        raise Corrupt("invalid_sqlite") from exc


def _parquet(path):
    try:
        import _duckdb as engine
    except ImportError as exc:
        raise Boundary("parquet_unavailable") from exc
    config = {
        "threads": 1,
        "memory_limit": "8MB",
        "enable_external_file_cache": False,
        "allocator_flush_threshold": "1MB",
        "temp_directory": "",
        "autoload_known_extensions": False,
        "autoinstall_known_extensions": False,
        "allow_community_extensions": False,
        "file_search_path": str(path),
    }
    try:
        with engine.connect(":memory:", config=config) as db:
            # Native binding avoids importing pandas/NumPy for SQL parameters.
            db.execute("SET streaming_buffer_size='128KB'")
            db.execute("SET disable_parquet_prefetching=true")
            db.execute("SET allowed_paths = [current_setting('file_search_path')]")
            db.execute("SET enable_external_access=false")
            relation = db.read_parquet(str(path), hive_partitioning=False)
            if any(
                t.id in {"list", "array", "map", "struct", "union", "blob"} for t in relation.types
            ):
                raise Boundary("unsupported_parquet_type")
            yield "data", _parquet_rows(relation, engine), False
    except (engine.OutOfMemoryException, engine.NotImplementedException) as exc:
        raise Boundary("parquet_limit") from exc
    except (engine.PermissionException, engine.CatalogException) as exc:
        raise Boundary("parquet_unavailable") from exc
    except engine.Error as exc:
        raise Corrupt("invalid_parquet") from exc


def _dataset(stream, ext, issues, scratch):
    # Snapshot only the authorized descriptor. Never reopen its name, follow
    # sidecars or let a reader interpret a caller-supplied URI or glob.
    stream.seek(0, 2)
    length = stream.tell()
    if length > 2**31:
        raise Boundary("dataset_limit")
    stream.seek(0)
    header = stream.read(20)
    if ext == ".sqlite":
        if not header.startswith(b"SQLite format 3\0") or len(header) != 20:
            raise Corrupt("invalid_sqlite")
        if header[18:20] != b"\x01\x01":
            raise Boundary("sqlite_snapshot_required")
    else:
        if length < 12 or header[:4] != b"PAR1":
            raise Corrupt("invalid_parquet")
        stream.seek(-8, 2)
        size, magic = struct.unpack("<I4s", stream.read(8))
        if magic != b"PAR1" or size > length - 12:
            raise Corrupt("invalid_parquet")
        if size > MIB:
            raise Boundary("schema_limit")
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        path = Path(directory).absolute() / "input"
        with path.open("xb") as dest:
            stream.seek(0)
            while dest.tell() < length:
                block = stream.read(min(262144, length - dest.tell()))
                if not block:
                    raise Corrupt("truncated_dataset")
                dest.write(block)
        if ext == ".sqlite":
            yield from _sqlite(path, issues)
        else:
            yield from _parquet(path)


def sheets(stream, ext, issues, *, computed=False, scratch=None):
    """Both modes retain cache metadata. Only the consumer knows which cells are required."""
    stream.seek(0)
    if ext == ".et":
        # Explicit compatibility path only. Proprietary codecs belong to the caller.
        magic = stream.read(8)
        stream.seek(0)
        if magic.startswith(b"PK\x03\x04"):
            ext = ".xlsx"
        elif magic == bytes.fromhex("d0cf11e0a1b11ae1"):
            ext = ".xls"
        else:
            raise Boundary("unsupported_table")
    if ext in DATASETS:
        yield from _dataset(stream, ext, issues, scratch)
    elif ext in {".csv", ".tsv"}:
        yield "data", _csv(stream, ext, issues), False
    elif ext == ".jsonl":
        yield "data", _jsonl(stream), False
    elif ext == ".xls":
        try:
            import xlrd
        except ImportError as exc:
            raise Boundary("xlrd_unavailable") from exc

        stream.seek(0, 2)
        if stream.tell() > 2 * MIB:
            raise Boundary("legacy_table_limit")
        stream.seek(0)
        try:
            book = xlrd.open_workbook(file_contents=stream.read(2 * MIB), on_demand=True)
        except (xlrd.XLRDError, xlrd.compdoc.CompDocError, struct.error) as exc:
            if "encrypt" in str(exc).lower():
                raise Boundary("encrypted") from exc
            raise Corrupt("parse_error") from exc
        with book:
            for sheet in book.sheet_names():
                s = book.sheet_by_name(sheet)
                yield (
                    sheet,
                    ((i + 1, list(map(str, s.row_values(i)))) for i in range(s.nrows)),
                    False,
                )
                book.unload_sheet(sheet)
    elif ext in {".xlsx", ".xlsm"}:
        with (
            archive(stream, table=True) as z,
            tempfile.TemporaryFile(dir=scratch) as data,
            tempfile.TemporaryFile(dir=scratch) as offsets,
        ):
            large = any(i.file_size > MEMBER and SHEET.fullmatch(i.filename) for i in z.infolist())
            links = relations(z, "xl/workbook.xml")
            _strings(z, data, offsets)
            seen = set()
            worksheets = 0
            for op, tag, attrs in xml(z, "xl/workbook.xml"):
                if op != "+" or tag != "sheet":
                    continue
                target = links.get(attrs.get("id"), "")
                name = attrs.get("name")
                if not name or len(name) > 255 or name in seen:
                    raise Corrupt("invalid_sheet")
                seen.add(name)
                if target.startswith("xl/chartsheets/"):
                    continue
                if not target.startswith("xl/worksheets/"):
                    raise Corrupt("invalid_sheet")
                worksheets += 1
                yield name, _rows(z, target, data, offsets), large
            if not worksheets and seen:
                raise Boundary("no_worksheets")
            if not seen:
                raise Corrupt("missing_sheet")
    else:
        raise Boundary("unsupported_table")


def _numeric(value):
    try:
        result = Decimal(value)
    except InvalidOperation:
        return None
    return result if result.is_finite() else None


def _matches(row, filters):
    # A definite mismatch excludes the row regardless of predicate order.
    unknown = None
    for i, wanted in filters:
        cell = row[i] if i < len(row) else ""
        if isinstance(cell, FormulaCell) and (cell.cached is None or cell.error):
            unknown = cell
        elif cell != wanted:
            return False
    if unknown is not None:
        _required(unknown)
    return True


def aggregate(stream, ext, *, expected, sheet, column, operation="sum", where=None, scratch=None):
    """Exact decimal operations on pinned local bytes. No expressions or SQL."""
    if operation not in {"count", "sum", "min", "max", "mean"}:
        raise ValueError("unsupported operation")
    verify(stream, expected)
    issues = set()
    with (
        closing(sheets(stream, ext, issues, scratch=scratch)) as sources,
        localcontext() as ctx,
    ):
        ctx.prec = 128
        for title, rows, _ in sources:
            if title != sheet:
                continue
            headers = next(rows, (0, []))[1]

            def index(key, headers=headers):
                if headers.count(key) != 1:
                    raise ValueError("missing or ambiguous column")
                position = headers.index(key)
                _required(headers[position])
                return position

            at = index(column)
            filters = [(index(k), str(v)) for k, v in (where or {}).items()]
            total, count, extreme = Decimal(0), 0, None
            for _, row in rows:
                if not _matches(row, filters):
                    continue
                if at >= len(row) or _required(row[at]) == "":
                    continue
                count += 1
                if operation == "count":
                    continue
                value = _numeric(row[at])
                if value is None or len(value.as_tuple().digits) > 48 or abs(value.adjusted()) > 32:
                    raise ValueError("not a bounded number")
                total += value
                if extreme is None or (value < extreme if operation == "min" else value > extreme):
                    extreme = value
            if issues - {"sqlite_non_table_skipped", "sqlite_generated_skipped"}:
                raise Corrupt("invalid_table")
            verify(stream, expected)
            return {
                "count": count,
                "sum": total,
                "min": extreme,
                "max": extreme,
                "mean": total / count if count else None,
            }[operation]
    raise ValueError("unknown sheet")


def _preview(row):
    return [v[:48] for v in row[:12]]


class Profile:
    def __init__(self, title):
        self.title = title
        self.columns = self.rows = 0
        self.header = self.last = []
        self.samples, self.totals = [], []
        self.types = []
        self.formulas = []
        self.top = [Counter() for _ in range(5)]

    def feed(self, n, row):
        self.rows += 1
        self.columns = max(self.columns, len(row))
        self.last = [n, _preview(row)]
        for i, cell in enumerate(row):
            if len(self.formulas) == 12:
                break
            if isinstance(cell, FormulaCell):
                self.formulas.append([n, i + 1, cell.formula[:128], cell.cached is not None])
        if self.rows == 1:
            self.header = [v[:128] for v in row]
            return
        if self.rows <= 21:
            self.samples.append(self.last)
        if any("合计" in v or "总计" in v for v in row):
            self.totals = self.totals[-3:] + [self.last]
        for i, v in enumerate(row):
            if i == len(self.types):
                self.types.append(set())
            if not v:
                continue
            kind = "number" if _numeric(v) is not None else "text"
            self.types[i].add(kind)
            if i < len(self.top) and kind == "text":
                counts = self.top[i]
                key = v[:48]
                if key not in counts and len(counts) == 32:
                    # Bounded heavy-hitter candidates, never reported as exact counts.
                    for old in list(counts):
                        counts[old] -= 1
                        if not counts[old]:
                            del counts[old]
                else:
                    counts[key] += 1

    def card(self):
        return {
            "sheet": self.title,
            "rows": self.rows,
            "columns": self.columns,
            "header": self.header,
            "types": ["|".join(sorted(t)) or "empty" for t in self.types],
            "sample": self.samples,
            **({"formula_preview": self.formulas} if self.formulas else {}),
            "totals": self.totals,
            "last": self.last,
            "top_preview": {
                i: [key for key, _ in c.most_common(5)] for i, c in enumerate(self.top) if c
            },
        }


def scan(stream, ext, issues, *, scratch=None, force_schema=False):
    """Speculatively buffer only the small-table allowance across the workbook."""
    native, cards = [], []
    cells = size = card_bytes = 0
    large = force_schema
    for name, rows, oversized in sheets(stream, ext, issues, scratch=scratch):
        profile = Profile(name)
        large |= bool(oversized or len(cards) >= 15)
        for n, row in rows:
            profile.feed(n, row)
            cells += len(row)
            if not large:
                size += sum(map(len, row)) + len(row)
                size += sum(
                    len(v.formula) + len(v.shared or "") for v in row if isinstance(v, FormulaCell)
                )
                large = cells > 10000 or size > 1_000_000 or len(native) >= 10000
                if large:
                    native.clear()
                elif row:
                    native.append((name, n, tuple(row)))
        if ext in DATASETS:
            profile.rows -= 1  # Row zero contains catalog names, not a physical record.
        card = json.dumps(profile.card(), ensure_ascii=False, separators=(",", ":"))
        encoded = len(card.encode())
        card_bytes += encoded
        if encoded > CARD_BYTES or card_bytes > 512 * 1024:
            raise Boundary("schema_limit")
        cards.append((name, card))
    return ([], cards) if large else (native, [])
