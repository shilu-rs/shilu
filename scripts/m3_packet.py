"""Host-side turn ordering for the M3 offline comparison.

Use only revision membership and speaker metadata in the authorized corpus.
The caller opens witnesses through the read API, charges the serialized byte
budget and marks only the original ranked IDs as centers. A session opener
gives context to repeated assistant hits in hybrid chat retrieval.

>>> order_turns([(2, 1), (4, 1)], {1: [1, 2, 3, 4]}, {1: "user", 4: "assistant"}, 1, True)
[2, 1, 4, 3]
>>> order_turns([(2, 1), (4, 1)], {1: [1, 2, 3, 4]}, {}, 1, False)
[2, 4, 1, 3]
>>> order_turns([(2, 1)], {1: [1, 2], 2: [3]}, {}, 3, True)
[2, 1]
"""


def order_turns(ranked, revisions, speakers, radius, hybrid):
    queue = {}
    seen = set()
    for witness, revision in ranked:
        lead = revisions[revision][0]
        if (hybrid and radius and revision in seen
                and speakers.get(witness) == "assistant" and speakers.get(lead) == "user"):
            queue[lead] = None
        queue[witness] = None
        seen.add(revision)
    for distance in range(1, radius + 1):
        for witness, revision in ranked:
            group = revisions[revision]
            pos = group.index(witness)
            for neighbour in (pos - distance, pos + distance):
                if 0 <= neighbour < len(group):
                    queue[group[neighbour]] = None
    return list(queue)
