"""After swarmlab merges idea N into main and its test passes: file its negative, list it in
campaign/ideas.json, rebuild the negatives index, campaign/SWARM.md and the class registry (campaign/CLASSES.md).  python swarm/record.py N"""
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def write_board():
    cards = []
    for p in sorted((ROOT / "campaign" / "swarm").glob("*.json"), key=lambda p: int(p.stem)):
        try:
            cards.append(json.load(open(p)))
        except ValueError:
            pass
    cell = lambda s: str(s).replace("|", "/").replace("\n", " ")  # noqa: E731
    lines = ["# Swarm results", "",
             "One line per idea the swarm has finished and merged. Details in `campaign/swarm/<id>.md`.", "",
             "| # | Idea | Verdict | K4 | Controls | Planted |", "|---|---|---|---|---|---|"]
    for c in cards:
        lines.append("| %s | %s | %s | %s | %s | %s |" % (c["id"], cell(c["title"]), c["verdict"], cell(c["k4_result"]),
                                                       cell(c["controls"]), cell(c["planted"])))
    (ROOT / "campaign" / "SWARM.md").write_text("\n".join(lines) + "\n")
    write_classes(cards)


def classes(cards):
    """The class registry: one entry per structural test, from the cards that carry a "class" entry."""
    return [{"idea": c["id"], "status": c["verdict"][6:], "name": c["class"]["name"], "definition": c["class"]["definition"],
             "proof": c["class"]["proof"], "planted": c["class"]["planted"], "survivors": c["class"].get("survivors", ""),
             "stops": c["class"]["stops"]} for c in cards if c.get("class") and c["verdict"].startswith("class-")]


def classes_text(reg):
    cell = lambda s: " ".join(str(s).split())  # noqa: E731
    lines = ["# Classes of method: what is proven", "",
             "One entry per structural test (a test of every method in a class at once, not of one method). Built by",
             "`swarm/record.py` from the result cards; do not edit. Details in `campaign/swarm/<idea>.md`.", "",
             "**Closed** = no method in the class can produce K4 with the known letters in place: do not propose or test",
             "members of it. **Open** = members survive. **Undecided** = the known letters cannot settle it.", ""]
    for status, head in (("closed", "Closed"), ("open", "Open"), ("undecided", "Undecided")):
        lines += ["## %s" % head, ""]
        rows = [r for r in reg if r["status"] == status]
        for r in rows:
            lines.append("- **%s** (idea %s, %s, planted %s). %s%s *So:* %s" % (
                cell(r["name"]), r["idea"], r["proof"], cell(r["planted"]), cell(r["definition"]),
                " *Survivors:* %s." % cell(r["survivors"]) if r["survivors"] else "", cell(r["stops"])))
        lines += ["- (none yet)" if not rows else "", ""] if not rows else [""]
    return "\n".join(lines).rstrip() + "\n"


def write_classes(cards):
    reg = classes(cards)
    (ROOT / "campaign" / "classes.json").write_text(json.dumps(reg, indent=1, ensure_ascii=False) + "\n")
    (ROOT / "campaign" / "CLASSES.md").write_text(classes_text(reg))


def main(i):
    card = json.load(open(ROOT / "campaign" / "swarm" / ("%d.json" % i)))
    idea = {}
    if os.environ.get("SWARM_IDEA_FILE"):
        try:
            idea = json.load(open(os.environ["SWARM_IDEA_FILE"]))
        except (OSError, ValueError):
            pass
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if card["verdict"] not in ("duplicate", "untestable"):
        n = card["negative"]
        subprocess.run([sys.executable, "-m", "kryptos", "negatives", "add", "--family", n["family"], "--hypothesis",
                        n["hypothesis"], "--scope", n["scope"], "--outcome", n["outcome"], "--confidence", n["confidence"],
                        "--who", "this repo (swarm, idea %d)" % i, "--when", today, "--source", "campaign/swarm/%d.md" % i],
                       cwd=str(ROOT), capture_output=True, text=True, check=True)
    ip = ROOT / "campaign" / "ideas.json"
    ideas = json.load(open(ip))
    if str(i) not in [str(x["id"]) for x in ideas]:
        scripts = sorted((ROOT / "attacks").glob("%d_*.py" % i))
        ideas.append({"id": str(i), "title": card["title"], "script": "attacks/" + scripts[0].name if scripts else "",
                      "est_min": idea.get("minutes", 0), "why": idea.get("why", "")})
        ip.write_text(json.dumps(ideas, indent=1, ensure_ascii=False))
    subprocess.run([sys.executable, "-m", "kryptos", "negatives", "build"], cwd=str(ROOT), capture_output=True)
    write_board()


if __name__ == "__main__":
    main(int(sys.argv[1]))
