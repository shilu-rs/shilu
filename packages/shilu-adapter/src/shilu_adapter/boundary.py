"""Per-request disclosure checks, with no durable adapter state."""
from dataclasses import dataclass, field

from .protocol import digest, encode, require

SINKS = ("navigation", "selector", "reader", "output", "logs", "cache")
STAGES = ("captured", "witnessed", "indexed", "located", "authorized", "selected", "opened")


class Monitor:
    """An optional trusted observer sees the exact data crossing each adapter boundary."""
    def __init__(self, observe=None):
        self.observe = observe
        self.counts = {name: {"calls": 0, "bytes": 0} for name in SINKS}

    def send(self, name, payload):
        raw = encode(payload).encode()
        if self.observe:
            self.observe(name, raw)
        self.counts[name]["calls"] += 1
        self.counts[name]["bytes"] += len(raw)
        return payload


@dataclass
class Ledger:
    stages: dict = field(default_factory=lambda: {s: [] for s in STAGES})
    excluded: dict = field(default_factory=dict)
    bypass: list = field(default_factory=list)

    def mark(self, stage, w):
        if w not in self.stages[stage]:
            self.stages[stage].append(w)

    def report(self):
        # Account for each input coordinate, including a host-supplied capture cohort.
        lost = set().union(*self.stages.values()) - set(self.stages["opened"]) - self.excluded.keys()
        return {**self.stages, "excluded": self.excluded, "index_bypass": self.bypass,
                "unexplained_drop": sorted(lost)}


class Snapshot:
    def __init__(self, client, domain_id, clearance, privacy):
        self.client = client
        self.domain = domain_id
        self.store = client.capabilities["store_id"]
        self.allowed = client.allow.intersection(clearance)
        self.privacy = privacy
        require(self.allowed and self.domain == client.capabilities["domain_id"])
        self.head = client.export(op="diagnostics")
        self.check(self.head)

    def check(self, frame):
        require(frame["domain_id"] == self.domain and frame["store_id"] == self.store
                and frame["epoch"] == self.head["epoch"] and frame["root"] == self.head["root"])

    def frame(self, response):
        require(response["cursor"] == self.head["root"]
                and response["revocation_epoch"] == self.head["epoch"]
                and response.get("derived_bytes_to_reader", 0) == 0)
        return response

    def permitted(self, row):
        return (row["visible"] is True and row["destroyed"] is False and row["kind"] == 1
                and row["namespace"] in self.allowed and self.privacy(dict(row)))

    def visible(self, ids):
        if not ids:
            return {}
        require(all(type(w) is int and w > 0 for w in ids))
        ordered = list(ids)
        visible = {}
        for start in range(0, len(ordered), 1024):
            result = self.client.export(op="visibility", witnesses=ordered[start:start + 1024])
            self.check(result)
            visible.update((r["w"], r) for r in result["rows"] if self.permitted(r))
        return visible

    def recheck(self, originals):
        rows = self.visible(originals)
        require(rows.keys() == originals.keys())
        for w, item in originals.items():
            require(rows[w]["namespace"] == item["namespace"] and rows[w]["r"] == item["revision"]
                    and rows[w]["source"] == item["source"])

    def original(self, row, bounds):
        w = row["w"]
        data = bytearray()
        expected = None
        while True:
            frame = self.frame(self.client.open(
                w, cursor=self.head["root"], offset=len(data), length=2048,
                namespaces=sorted(self.allowed), **bounds))
            receipt = frame["read_sigma"]
            require(all(receipt[key] == [w] for key in ("authorized", "opened", "delivered"))
                    and len(frame["evidence"]) == 1)
            part = frame["evidence"][0]
            require(part["w"] == w and part["namespace"] == row["namespace"]
                    and part["revision"] == row["r"] and part["source"] == row["source"]
                    and part["derived"] is False and part["kind"] == 1
                    and part.get("origin_channel") != "external_memory"
                    and part["offset"] == len(data))
            identity = part["total_bytes"], part["quote_sha256"]
            require(expected is None or identity == expected)
            expected = identity
            chunk = part["text"].encode() if "text" in part else bytes.fromhex(part["bytes_hex"])
            require(chunk and len(chunk) == part["length"] and digest(chunk) == part["range_sha256"])
            data.extend(chunk)
            if len(data) >= part["total_bytes"]:
                require(len(data) == part["total_bytes"] and digest(data) == part["quote_sha256"])
                return dict(w=w, namespace=row["namespace"], source=row["source"],
                            revision=row["r"], quote_sha256=part["quote_sha256"], text=data.decode())
