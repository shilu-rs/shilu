"""Streaming table profile card builder extracted from tables.py for LOC headroom."""

from collections import Counter


def _preview(row):
    return [v[:48] for v in row[:12]]


class Profile:
    def __init__(self, title, numeric_fn, formula_cls):
        self.title = title
        self._numeric = numeric_fn
        self._formula_cls = formula_cls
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
            if isinstance(cell, self._formula_cls):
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
            kind = "number" if self._numeric(v) is not None else "text"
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
