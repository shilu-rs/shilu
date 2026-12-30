"""Synthetic workbooks and isolated, immutable dataset snapshots."""

import json
import os
import sqlite3
import struct
import subprocess
import sys
import zipfile
from contextlib import closing
from decimal import Decimal
from pathlib import Path

import pytest

from shilu_parsers import aggregate, ingest
from shilu_parsers.streams import Boundary, fingerprint
from shilu_parsers.tables import TABLES, scan


def parse(path, **kwargs):
    with path.open("rb") as stream:
        return ingest(stream, path.name, domain_id="owner", scratch=path.parent, **kwargs)


def calculate(path, *, column="Amount", sheet="Data", **options):
    with path.open("rb") as stream:
        digest, _ = fingerprint(stream)
        return aggregate(
            stream,
            path.suffix,
            sheet=sheet,
            column=column,
            expected=digest,
            scratch=path.parent,
            **options,
        )


HEADER = '<row><c t="s"><v>0</v></c><c t="s"><v>1</v></c><c t="s"><v>2</v></c><c t="s"/></row>'


def book(path, **sheets):
    with zipfile.ZipFile(path, "w") as z:
        entries, links = [], []
        for i, (name, rows) in enumerate(sheets.items()):
            directory = "chartsheets" if rows is None else "worksheets"
            target = f"{directory}/sheet{i}.xml"
            entries.append(f'<sheet name="{name}" id="s{i}"/>')
            links.append(f'<Relationship Id="s{i}" Target="{target}"/>')
            xml = (
                "<chartsheet/>"
                if rows is None
                else f"<worksheet><sheetData>{rows}</sheetData></worksheet>"
            )
            z.writestr(f"xl/{target}", xml)
        z.writestr("xl/workbook.xml", "<book>" + "".join(entries) + "</book>")
        z.writestr("xl/_rels/workbook.xml.rels", "<r>" + "".join(links) + "</r>")
        z.writestr(
            "xl/sharedStrings.xml",
            "<sst><si><t>Region</t></si><si><t>Amount</t></si><si><t>Note</t></si></sst>",
        )
    return path


@pytest.mark.parametrize("suffix", [".xlsx", ".xlsm"])
def test_cached_values_and_formula_entities(tmp_path, suffix):
    rows = HEADER + (
        '<row><c t="str"><f>"A"</f><v>A</v></c><c><f>10+20</f><v>30</v></c>'
        '<c><f>IF(A2="","","")</f><v/></c></row>'
        '<row><c t="str"><v>合计</v></c><c><f>SUM(B2:B2)</f><v>30</v></c>'
        '<c t="str"><f>""</f><v/></c></row>'
    )
    path = book(tmp_path / ("book" + suffix), Chart1=None, Data=rows, Chart2=None)
    result = parse(path)
    assert result.anchor.coverage_state == "full_native"
    header, row, total = result.native
    assert header.cells == ("Region", "Amount", "Note", "")
    assert row.coordinate == ("Data", 2)
    assert row.cells == ("A", "30", '=IF(A2="","","")')
    assert row.cells[1].formula == "=10+20" and row.cells[1].cached == "30"
    assert row.cells[2].cached is None
    assert total.cells[2].cached == total.cells[2] == ""
    assert calculate(path, where={"Region": "A"}) == 30
    assert calculate(path, where={"Region": "合计", "Note": ""}) == 30
    assert calculate(path, column="Note", where={"Region": "合计"}, operation="count") == 0
    with pytest.raises(ValueError, match="no cached value"):
        calculate(path, where={"Note": ""})
    (card,) = parse(path, force_schema=True).derived
    profile = json.loads(card.text)
    assert profile["types"] == ["text", "number", "text"]
    assert profile["totals"] == [[3, ["合计", "30", ""]]]
    assert [2, 2, "=10+20", True] in profile["formula_preview"]
    with pytest.raises(ValueError, match="unknown sheet"):
        calculate(path, sheet="Chart1")


def test_exact_filtered_sum_and_uncached_shared_dependents(tmp_path):
    rows = HEADER + (
        '<row><c><v>skip</v></c><c><f t="shared" si="8"/></c></row>'
        '<row><c><v>A</v></c><c><f t="shared" si="2">1/10</f><v>0.10</v></c>'
        '<c><f t="shared" si="9"/></c></row>'
        '<row><c><v>A</v></c><c><f t="shared" si="2"/><v>0.20</v></c></row>'
        "<row><c><v>A</v></c><c><f>1-1</f><v>0</v></c></row>"
    )
    path = book(
        tmp_path / "book.xlsx", Other=HEADER + '<row><c r="B2"><f>1</f></c></row>', Data=rows
    )
    common = {"where": {"Region": "A"}}
    assert calculate(path, **common) == Decimal("0.30")
    assert calculate(path, operation="count", **common) == 3
    assert calculate(path, operation="mean", **common) == Decimal("0.10")
    assert calculate(path, operation="min", **common) == 0
    assert calculate(path, operation="max", **common) == Decimal("0.20")
    assert parse(path).native[-2].cells[1].shared == "2"
    for options in ({}, {"sheet": "Other"}, {"where": {"Note": ""}}, {"operation": "count"}):
        with pytest.raises(ValueError, match="no cached value"):
            calculate(path, **options)


@pytest.mark.parametrize(
    ("xml", "message"),
    [
        ('<c t="str"><f>""</f></c>', "no cached value"),
        ('<c t="e"><f>1/0</f><v>#DIV/0!</v></c>', "cached an error"),
        ("<c><f>10^33</f><v>1e33</v></c>", "not a bounded number"),
        ("<c><f>SUM(A1:A3)</f></c>", "no cached value"),
    ],
)
def test_no_evaluation_or_silent_undercount(tmp_path, xml, message):
    path = book(tmp_path / "bad.xlsx", Data=HEADER + f"<row><c/>{xml}</row>")
    with pytest.raises(ValueError, match=message):
        calculate(path)


def test_empty_styles_are_not_indexes_and_corrupt_indexes_still_fail(tmp_path):
    path = tmp_path / "book.xlsx"
    for raw in ("", "<v/>"):
        result = parse(book(path, Data=f'<row><c r="B1" t="s">{raw}</c></row>'))
        assert result.native[0].cells == ("", "")
    for raw in ("3", "-1", "bad"):
        result = parse(book(path, Data=f'<row><c t="s"><v>{raw}</v></c></row>'))
        assert result.reasons == ("invalid_shared_string",)
    assert parse(book(path, Chart=None)).reasons == ("no_worksheets",)


def test_et_opt_in_uses_compatible_containers_only(tmp_path):
    path = book(tmp_path / "data.et", Data=HEADER + "<row><c/><c><v>42</v></c></row>")
    assert parse(path, format_hint=".xlsx").native[1].cells == ("", "42")
    assert calculate(path) == 42
    path.write_bytes(b"unknown proprietary container")
    with path.open("rb") as f, pytest.raises(Boundary, match="unsupported_table"):
        scan(f, ".et", set(), scratch=tmp_path)


def test_et_legacy_compound_workbook(tmp_path):
    pytest.importorskip("xlrd")

    def record(tag, data):
        return struct.pack("<HH", tag, len(data)) + data

    def bof(kind):
        return record(0x809, struct.pack("<HHHHII", 0x600, kind, 0xDBB, 1997, 0, 6))

    # BIFF8 globals and worksheet stored as an ordinary OLE Book stream.
    raw = (
        bof(5)
        + record(0x85, struct.pack("<IBBBB", 40, 0, 0, 4, 0) + b"Data")
        + record(10, b"")
        + bof(16)
        + record(0x204, struct.pack("<HHHHB", 0, 0, 0, 4, 0) + b"Cost")
        + record(0x203, struct.pack("<HHHd", 1, 0, 0, 13))
        + record(10, b"")
    )
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<5H", header, 24, 62, 3, 65534, 9, 6)
    struct.pack_into("<9i", header, 40, 0, 1, 1, 0, 4096, -2, 0, -2, 0)
    struct.pack_into("<109i", header, 76, 0, *([-1] * 108))
    fat = struct.pack("<128i", -3, -2, *range(3, 10), -2, *([-1] * 118))
    directory = bytearray(512)
    for offset, name, kind, child, sector, size in (
        (0, "Root Entry", 5, 1, -2, 0),
        (128, "Book", 2, -1, 2, 4096),
    ):
        label = (name + "\0").encode("utf-16le")
        directory[offset : offset + len(label)] = label
        struct.pack_into("<HBBiii", directory, offset + 64, len(label), kind, 1, -1, -1, child)
        struct.pack_into("<ii", directory, offset + 116, sector, size)
    path = tmp_path / "legacy.et"
    path.write_bytes(header + fat + directory + raw.ljust(4096, b"\0"))
    assert parse(path, format_hint=".xls").native[1].cells == ("13.0",)
    assert calculate(path, column="Cost") == 13


def test_sqlite_only_ordinary_tables_and_literal_filters(tmp_path):
    path = tmp_path / "name?mode=rw#test.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE Data(Region TEXT, Amount TEXT);
            CREATE TABLE "B"";--" ("x""y" INTEGER);
            INSERT INTO "B"";--" VALUES(42);
            CREATE VIEW ShouldSkip AS SELECT missing_function(Amount) FROM Data;
            CREATE TABLE Computed(n, n2 AS (n * 2));
            INSERT INTO Computed(n) VALUES(3);
        """)
        db.executemany(
            "INSERT INTO Data VALUES(?, ?)",
            [("' OR 1=1 --", "0.1"), ("' OR 1=1 --", "0.2"), ("B", "123"), ("B", None)],
        )
        db.commit()
    original = path.read_bytes()
    path.chmod(0o400)
    result = parse(path)
    assert result.reasons == ("sqlite_generated_skipped", "sqlite_non_table_skipped")
    assert result.anchor.coverage_state == "partial_with_nav"
    assert {b.coordinate[0] for b in result.native} == {"Data", 'B";--'}
    assert result.native[-1].cells == ("B", "")
    assert calculate(path, where={"Region": "' OR 1=1 --"}) == Decimal("0.3")
    assert calculate(path, sheet='B";--', column='x"y') == 42
    with pytest.raises(ValueError, match="unknown sheet"):
        calculate(path, sheet="ShouldSkip")
    with pytest.raises(ValueError, match="missing or ambiguous"):
        calculate(path, column="Amount FROM Data --")
    assert path.read_bytes() == original
    assert list(tmp_path.iterdir()) == [path]


def test_sqlite_skip_virtual_and_shadow_tables(tmp_path):
    path = tmp_path / "data.sqlite"
    with closing(sqlite3.connect(path)) as db:
        if not db.execute("SELECT sqlite_compileoption_used('ENABLE_FTS5')").fetchone()[0]:
            pytest.skip("SQLite lacks FTS5")
        db.executescript("""
            CREATE VIRTUAL TABLE search USING fts5(words);
            INSERT INTO search VALUES('not part of Data');
            CREATE TABLE Data(Amount INTEGER);
            INSERT INTO Data VALUES(23);
        """)
    result = parse(path)
    assert result.reasons == ("sqlite_non_table_skipped",)
    assert [r.cells for r in result.native] == [("Amount",), ("23",)]
    assert calculate(path) == 23


def test_sqlite_wal_and_binary_boundaries(tmp_path):
    path = tmp_path / "data.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            "PRAGMA journal_mode=WAL; CREATE TABLE Data(Amount); INSERT INTO Data VALUES(3);"
        )
        assert parse(path).reasons == ("sqlite_snapshot_required",)
    with closing(sqlite3.connect(path)) as db:
        db.executescript("PRAGMA journal_mode=DELETE; INSERT INTO Data VALUES(x'20');")
    assert parse(path).reasons == ("binary_column",)


def parquet(path, query):
    engine = pytest.importorskip("_duckdb")
    with engine.connect(
        ":memory:",
        config={
            "threads": 1,
            "autoload_known_extensions": False,
            "autoinstall_known_extensions": False,
        },
    ) as db:
        db.sql(query).write_parquet(str(path), compression="uncompressed", row_group_size=8192)


def test_parquet_decimal_null_and_snapshot_binding(tmp_path):
    directory = tmp_path / "region=don't"
    directory.mkdir()
    path = directory / "data.parquet"
    parquet(
        path, """SELECT * FROM (VALUES ('a', 0.1), ('a', 0.2), ('b', NULL)) t(Region, Amount)"""
    )
    receipt = parse(path)
    assert receipt.anchor.coverage_state == "full_native"
    assert receipt.native[0].cells == ("Region", "Amount")
    assert receipt.native[-1].cells == ("b", "")
    assert calculate(path, sheet="data", where={"Region": "a"}) == Decimal("0.3")
    old = receipt.anchor.sha256_or_fast_sig
    with path.open("rb") as stream:
        path.rename(directory / "prior")
        path.write_bytes(b"new")
        assert aggregate(
            stream, ".parquet", sheet="data", column="Amount", expected=old, scratch=directory
        ) == Decimal("0.3")
    with path.open("rb") as stream, pytest.raises(PermissionError):
        aggregate(
            stream, ".parquet", sheet="data", column="Amount", expected=old, scratch=directory
        )


def test_parquet_nested_boundary(tmp_path):
    path = tmp_path / "data.parquet"
    parquet(path, "SELECT [1,2] AS Amount")
    assert parse(path).reasons == ("unsupported_parquet_type",)


@pytest.mark.parametrize("ext", [".parquet", ".sqlite"])
def test_dataset_corruption(tmp_path, ext):
    assert ext in TABLES
    path = tmp_path / ("data" + ext)
    path.write_bytes(b"truncated")
    assert parse(path).mode == "corrupted_skipped"


PROBE = """
import json, resource, sys
from pathlib import Path
from shilu_parsers import ingest, aggregate
def peak_mib():
    if sys.platform.startswith("linux"):
        for line in open("/proc/self/status"):
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) / 1024
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1048576 if sys.platform == "darwin" else 1024
    )
path = Path(sys.argv[1])
if path.suffix == ".parquet":
    import duckdb  # noqa: F401
baseline = peak_mib()
with path.open("rb") as stream:
    receipt = ingest(stream, path.name, domain_id="owner", scratch=path.parent)
    assert len(receipt.derived) == 1 and not receipt.native, receipt.reasons
    info = json.loads(receipt.derived[0].text)
    total = aggregate(stream, path.suffix, sheet="data", column="Amount",
                      where={"Region": "A"}, scratch=path.parent,
                      expected=receipt.anchor.sha256_or_fast_sig)
    peak = peak_mib()
    print(json.dumps([info["rows"], info["last"][0], str(total),
                      peak, max(0.0, peak - baseline),
                      "pyarrow" in sys.modules]))
"""


@pytest.mark.parametrize("ext", [".sqlite", ".parquet"])
def test_large_dataset_streaming_budget(tmp_path, ext):
    pytest.importorskip("resource")
    path = tmp_path / ("data" + ext)
    if ext == ".sqlite":
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE data(Region TEXT, Amount TEXT, note TEXT)")
            db.executemany(
                "INSERT INTO data VALUES(?,?,?)",
                (("A" if i % 2 else "B", "0.10", str(i).zfill(240)) for i in range(100000)),
            )
            db.commit()
    else:
        parquet(
            path,
            """SELECT CASE WHEN i % 2 = 0 THEN 'B' ELSE 'A' END AS Region,
                0.10 AS Amount, lpad(i::varchar, 240, '0') AS note
                FROM range(100000) t(i)""",
        )
    assert path.stat().st_size > 20 * 1048576
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parents[1] / "src"))
    result = subprocess.check_output(
        [sys.executable, "-B", "-c", PROBE, str(path)], env=env, timeout=90
    )
    rows, last, total, rss, delta, pyarrow = json.loads(result)
    print(ext, path.stat().st_size, f"{rss:.2f} MiB (delta {delta:.2f} MiB)")
    assert (rows, last, Decimal(total)) == (100000, 100000, Decimal(5000))
    if ext == ".parquet":
        assert not pyarrow and delta <= 48 and rss <= 128
    else:
        assert not pyarrow and rss <= 64
    assert list(tmp_path.iterdir()) == [path]


def test_filter_order_cannot_change_rows_or_cache_requirements(tmp_path):
    rows = HEADER + (
        "<row><c><v>excluded</v></c><c><f>1</f></c><c><f>2</f></c></row>"
        "<row><c><v>ok</v></c><c><v>9</v></c><c><v>X</v></c></row>"
    )
    path = book(tmp_path / "filters.xlsx", Data=rows)
    for filters in ({"Note": "X", "Region": "ok"}, {"Region": "ok", "Note": "X"}):
        assert calculate(path, where=filters) == 9
    with pytest.raises(ValueError, match="no cached value"):
        calculate(path, where={"Note": "X", "Region": "excluded"})


def test_late_sqlite_record_limit_discards_partial_results(tmp_path):
    path = tmp_path / "oversize.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE Data(Amount);
            INSERT INTO Data VALUES(2),(3),(zeroblob(1100000));
        """)
    result = parse(path)
    assert not result.blocks and result.anchor.coverage_state == "known_boundary"
    assert result.reasons == ("sqlite_limit",)
    with pytest.raises(Boundary):
        calculate(path)
    assert list(tmp_path.iterdir()) == [path]


def test_missing_optional_readers_are_boundaries(tmp_path):
    path = tmp_path / "data.parquet"
    parquet(path, "SELECT 1 AS Amount")
    # No site packages in the child. The real standard-library parser still runs.
    probe = """
import sys
from pathlib import Path
from shilu_parsers import ingest
path = Path(sys.argv[1])
with path.open("rb") as f:
    for suffix, reason in [(".parquet", "parquet_unavailable"), (".xls", "xlrd_unavailable")]:
        result = ingest(f, "data" + suffix, domain_id="owner", scratch=path.parent)
        assert result.anchor.coverage_state == "known_boundary" and result.reasons == (reason,)
"""
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).parents[1] / "src"))
    subprocess.run(
        [sys.executable, "-B", "-S", "-c", probe, str(path)], check=True, env=env, timeout=15
    )


def test_sqlite_aggregate_does_not_read_other_tables(tmp_path):
    path = tmp_path / "mixed.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE A(large_value);
            INSERT INTO A VALUES(zeroblob(1100000));
            CREATE TABLE Data(Amount);
            INSERT INTO Data VALUES(15);
        """)
    assert calculate(path) == 15
    assert parse(path).reasons == ("sqlite_limit",)


def test_unknown_sheet_target_still_rejected(tmp_path):
    path = tmp_path / "bad.xlsx"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("xl/workbook.xml", '<book><sheet name="Broken" id="s"/></book>')
        z.writestr(
            "xl/_rels/workbook.xml.rels", '<r><Relationship Id="s" Target="other/x.xml"/></r>'
        )
        z.writestr("xl/other/x.xml", "<worksheet/>")
    assert parse(path).reasons == ("invalid_sheet",)


def test_extensions_outside_cells_cannot_modify_formulas(tmp_path):
    ext = '<extLst><ext xmlns:xm="urn:ext"><xm:f>Sheet1!A1:A5</xm:f><t>abc</t><v>5</v></ext></extLst>'
    data = ext + HEADER + '<row><c t="str"><v>A</v></c><c><f>4+3</f><v>7</v></c></row>' + ext
    path = book(tmp_path / "extended.xlsx", Data=data)
    receipt = parse(path)
    assert receipt.anchor.coverage_state == "full_native"
    assert receipt.native[-1].cells[1].formula == "=4+3"
    assert calculate(path, where={"Note": ""}) == 7
