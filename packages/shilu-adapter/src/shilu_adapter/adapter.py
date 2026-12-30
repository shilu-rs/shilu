"""Read_sigma: authorize a snapshot, open originals, optionally call a Reader."""
from .boundary import Ledger, Monitor, Snapshot
from .protocol import ProtocolError, digest, require

PATHS = ("auto", "thin", "thin+counterevidence", "full", "legacy")


PUBLIC_SCOPE_ABSTAIN_POLICY = (
    "当前授权范围内没有可核实的原件。明确说明证据不足，不得附和问题中的假设、"
    "编造私域背景或解释私域词条。请用户提供可核实的原件或确认授权范围。"
)


class Adapter:
    def __init__(self, client, capability, *, domain_id, transport=None,
                 privacy=lambda row: True, observe=None, log=None):
        self.client = client
        self.capability = capability
        self.domain_id = domain_id
        self.transport = transport
        self.privacy = privacy
        self.observe = observe
        self.log = log

    def read(self, question, *, path="thin", query=None, limit=5, anchor_kind=None,
             anchor_value=None, changes_since=None, slot=None, captured=(), on_token=None):
        require(path in PATHS and isinstance(question, str) and question.strip()
                and type(limit) is int and 1 <= limit <= 32)
        require((anchor_kind is None) == (anchor_value is None))
        require(not slot or set(slot) == {"scope", "subject", "key"})
        if changes_since is not None and path == "thin+counterevidence":
            raise ProtocolError("counter-search does not support changes_since")
        cap = self.capability
        require("text" in cap.modalities)
        snap = Snapshot(self.client, self.domain_id, cap.auth_clearance, self.privacy)
        monitor = Monitor(self.observe)
        ledger = Ledger()
        query = question if query is None else query
        require(isinstance(query, str))
        options = dict(namespaces=sorted(snap.allowed), limit=limit)
        bounds = {}
        if changes_since is not None:
            require(anchor_kind is None and path != "legacy")
            bounds["changes_since"] = changes_since
            options.update(bounds)
        else:
            options.update(fields="index", kind=1)
            if anchor_kind is not None:
                options.update(anchor_kind=anchor_kind, anchor_value=anchor_value)
            else:
                options.update(query=query)
        # Legacy uses the native collect ranking alone. Excerpts are never model input.
        retrieve = self.client.collect if path == "legacy" else self.client.locate
        frame = snap.frame(retrieve(**options))
        primary = {r["w"]: r for r in frame["evidence"] if r.get("event") != "revoked"}
        guard_calls = layer_calls = 0
        counter, owner, flags = {}, set(), []
        # Compatibility spelling only. Calibration never enables optional modules.
        if path == "auto":
            path = "thin"
        guarded = path == "thin+counterevidence"
        if guarded:
            from .guard import search, assess, source_groups, instruction, validate_answer
            subject = slot["subject"] if slot else query
            resolved = set()
            counter, owner, flags, guard_calls = search(snap, subject, slot, resolved=resolved)
            for row in primary.values():
                for w in row.get("also_in", ()):
                    counter.setdefault(w, {"w": w})

        candidates = {**counter, **primary}
        cohort = list(dict.fromkeys([*captured, *candidates]))
        visible = snap.visible(cohort)
        budget = cap.effective_window_tokens
        if path == "full" and not bounds:
            from .layers import expand_units
            primary = expand_units(snap, primary, visible)
            candidates.update(primary)
        # Only report scoped, visible IDs. Hidden and missing IDs are indistinguishable.
        for w, row in visible.items():
            if w not in candidates:
                ledger.excluded[w] = "outside_retrieval_page"
            ledger.mark("captured", w)
            ledger.mark("witnessed", w)
            if row["seq"] <= snap.head["searchable_s"] or (
                    not bounds and row["seq"] <= frame["searchable_s"]):
                ledger.mark("indexed", w)
            elif bounds and w in primary:
                ledger.bypass.append(w)

        ranked = [w for w in dict.fromkeys([*primary, *counter]) if w in visible]
        if ranked:
            directory = monitor.send("navigation", ranked)
            for w in directory:
                ledger.mark("located", w)
                ledger.mark("authorized", w)
            ranked = monitor.send("selector", directory)
        originals = {}
        for w in ranked:
            ledger.mark("selected", w)
            item = snap.original(visible[w], bounds)
            require(candidates[w].get("quote_sha256", item["quote_sha256"]) == item["quote_sha256"])
            originals[w] = item
            ledger.mark("opened", w)

        trace = [w for w in counter if w in originals]
        citation_request = citations = None
        if guarded:
            flags = assess(originals, owner, flags)
            groups = source_groups(originals)
            if len(set(groups.values())) > 1:
                citation_request = instruction(groups, resolved)
        evidence = list(originals.values())
        answers = []
        rounds = []
        if evidence:
            if path == "full":
                from .layers import chapters
                batches = chapters(evidence, budget)
            else:
                batches = [[dict(w=item["w"], text=item["text"]) for item in evidence]]
            positions = dict.fromkeys(originals, 0)
            for batch in batches:
                if path == "full":
                    layer_calls += 1
                ranges = []
                for part in batch:
                    w, text = part["w"], part["text"]
                    start = positions[w]
                    end = start + len(text)
                    # Check the actual layer output, including order and continuity.
                    require(text == originals[w]["text"][start:end] and text)
                    positions[w] = end
                    ranges.append(dict(w=w, length=len(text.encode()), sha256=digest(text.encode())))
                rounds.append(ranges)
                if self.transport:
                    messages = [{"role": "user", "content": question}]
                    messages.extend({"role": "user", "content": r["text"]} for r in batch)
                    snap.recheck(originals)

                    def emit(token):
                        require(isinstance(token, str))
                        if token and on_token:
                            snap.recheck(originals)
                            on_token(monitor.send("output", token))

                    if citation_request and getattr(self.transport, "structured_citations", False) is True:
                        # A partial answer cannot yet prove citation coverage.
                        messages.insert(0, citation_request)
                        answer = self.transport(monitor.send("reader", messages), lambda _: None)
                        require(isinstance(answer, str))
                        citations = validate_answer(answer, groups, resolved)
                        emit(answer)
                    else:
                        answer = self.transport(monitor.send("reader", messages), emit)
                    require(isinstance(answer, str))
                    answers.append(answer)
            require(all(positions[w] == len(item["text"]) for w, item in originals.items()))

        result = dict(protocol=1, path=path, evidence=evidence, answers=answers, rounds=rounds,
                      ledger=ledger.report(), guard_calls=guard_calls, guard_trace=trace,
                      guard_flags=flags, layer_calls=layer_calls, derived_bytes_to_reader=0,
                      abstain=not evidence, public_scope_empty=not evidence,
                      abstain_policy=None if evidence else PUBLIC_SCOPE_ABSTAIN_POLICY,
                      more=frame.get("next_start") is not None)
        if citations is not None:
            result["citations"] = citations
        elif citation_request:
            # Offline or legacy text delivery. Supply the same contract to the host
            # without claiming a verified answer or changing its input messages.
            result["citation_request"] = citation_request
        if self.log:
            self.log(monitor.send("logs", dict(path=path, opened=len(evidence))))
        if originals:
            snap.recheck(originals)
        monitor.send("output", result)
        result["sinks"] = monitor.counts
        return result
