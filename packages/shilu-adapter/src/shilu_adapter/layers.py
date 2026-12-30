"""Optional, stateless chapter delivery. Never combine or recycle model outputs."""
from .protocol import require


def chapters(originals, byte_limit):
    for item in originals:
        text = item["text"]
        start = 0
        while start < len(text):
            # A conservative proxy without a tokenizer. Never cut a UTF-8 character.
            body = text[start:start + byte_limit].encode()[:byte_limit].decode(errors="ignore")
            require(body)
            if start + len(body) < len(text):
                boundary = body.rfind("\n")
                if boundary >= len(body) // 2:
                    body = body[:boundary + 1]
            yield [{"w": item["w"], "text": body}]
            start += len(body)


def expand_units(snapshot, primary, visible):
    """A matching witness can be only one 4096-byte slice of a larger unit."""
    expanded = {}
    visited = set()
    for w in primary:
        if w not in visible or visible[w]["u"] in visited:
            continue
        unit = visible[w]
        visited.add(unit["u"])
        siblings = snapshot.client.export(op="visibility", logical=unit["logical"])
        snapshot.check(siblings)
        for row in siblings["rows"]:
            if (row["u"], row["r"]) == (unit["u"], unit["r"]) and snapshot.permitted(row):
                visible[row["w"]] = row
                expanded[row["w"]] = primary.get(row["w"], row)
        require(w in expanded)
    return expanded
