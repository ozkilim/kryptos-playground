"""The K4 judge for a worker's result card (run by swarmlab before anything is committed).

The harness has already checked the required keys, the verdict and that an attack script exists. This adds the
K4 rules:
* every verdict except duplicate/untestable must carry a complete negatives entry;
* a structural test (verdict class-closed / class-open / class-undecided) must define its class, say how it was
  decided and show that the test finds planted members of the class. A class is only "closed" by an exact test, or
  by a statistical one with a stated false positive rate, with every planted member found.
"""
import json
import re
import sys

NEG_KEYS = ("family", "hypothesis", "scope", "outcome", "confidence")
CLASS_KEYS = ("name", "definition", "proof", "planted", "stops")


def problems(card):
    out = []
    if card["verdict"] not in ("duplicate", "untestable"):
        missing = [k for k in NEG_KEYS if not (card.get("negative") or {}).get(k)]
        if missing:
            out.append("result card's negative entry lacks %s" % ", ".join(missing))
    if card["verdict"].startswith("class-"):
        c = card.get("class") or {}
        missing = [k for k in CLASS_KEYS if not c.get(k)]
        if missing:
            return out + ["a class-* verdict needs a \"class\" entry with %s" % ", ".join(missing)]
        if c["proof"] not in ("exact", "statistical"):
            out.append('class proof must be "exact" or "statistical"')
        if len(c["definition"]) < 80:
            out.append("class definition is too short to be a definition (say exactly which methods are in it)")
        m = re.match(r"\s*(\d+)\s*/\s*(\d+)", str(c["planted"]))
        if not m or int(m.group(2)) < 2:
            out.append('class planted must start with "found/planted", at least 2 planted members, e.g. "3/3"')
        elif card["verdict"] == "class-closed" and m.group(1) != m.group(2):
            out.append("class-closed needs every planted member found (%s): a test that misses members proves nothing" % m.group(0))
        if card["verdict"] == "class-closed" and c["proof"] == "statistical" and not c.get("false_positive"):
            out.append("a statistical class-closed needs false_positive (the rate at which a true member would be rejected)")
        if card["verdict"] == "class-open" and not c.get("survivors"):
            out.append("class-open needs survivors: how many members are left and an example")
    elif card.get("class"):
        out.append("a card with a \"class\" entry must use a class-* verdict")
    return out


if __name__ == "__main__":
    bad = problems(json.load(open(sys.argv[1])))
    if bad:
        sys.exit("; ".join(bad))
