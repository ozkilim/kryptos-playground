"""After swarmlab merges idea N into main and its test passes: file its negative, list it in
campaign/ideas.json, rebuild the negatives index and campaign/SWARM.md.  python swarm/record.py N"""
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
