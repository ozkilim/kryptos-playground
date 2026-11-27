"""The K4 judge for a worker's result card (run by swarmlab before anything is committed).

The harness has already checked the required keys, the verdict and that an attack script exists. This adds the
K4 rule: every verdict except duplicate/untestable must carry a complete negatives entry.
"""
import json
import sys

NEG_KEYS = ("family", "hypothesis", "scope", "outcome", "confidence")

card = json.load(open(sys.argv[1]))
if card["verdict"] not in ("duplicate", "untestable"):
    missing = [k for k in NEG_KEYS if not (card.get("negative") or {}).get(k)]
    if missing:
        sys.exit("result card's negative entry lacks %s" % ", ".join(missing))
