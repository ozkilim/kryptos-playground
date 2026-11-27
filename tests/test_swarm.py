"""The K4 side of the swarm handshake: swarm.toml, the prompts' placeholders, the judge and the record step."""
import json
import subprocess
import sys
import tempfile
import _runner  # noqa: F401
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read_manifest():
    text = (ROOT / "swarm.toml").read_text()
    try:
        import tomllib
        return tomllib.loads(text)
    except ImportError:
        pass
    try:
        from swarmlab.manifest import parse_toml
        return parse_toml(text)
    except ImportError:
        return None


def test_manifest_points_at_real_files():
    m = read_manifest()
    if m is None:                       # neither tomllib (3.11+) nor swarmlab available: nothing to parse with
        return
    for k in ("worker", "ideator"):
        assert (ROOT / m["prompts"][k]).exists()
    assert (ROOT / m["ideas"]["seed"]).exists()
    assert "signal" in m["result"]["alert"] and set(m["result"]["no_code"]) <= set(m["result"]["verdicts"])
    assert m["git"]["name"] == "Oz Kilim"


def test_seed_ideas_and_prompts_are_complete():
    seeds = json.load(open(ROOT / "swarm" / "seed_ideas.json"))
    assert seeds and all(x["title"] and x["why"] and x["plan"] for x in seeds)
    w = (ROOT / "swarm" / "WORKER_PROMPT.md").read_text()
    assert all("{{%s}}" % k in w for k in ("ID", "TITLE", "WHY", "PLAN", "WORKER", "HOURS", "SWARM"))
    i = (ROOT / "swarm" / "IDEATOR_PROMPT.md").read_text()
    assert all("{{%s}}" % k in i for k in ("N", "QUEUE", "SUGGESTIONS", "SWARM"))
    assert "swarm/swarm.py" not in w + i


def test_judge_wants_a_complete_negative():
    card = {"id": 90, "title": "t", "verdict": "dead", "k4_result": "0", "controls": "0", "planted": "3/3", "tested": 1,
            "scope_limits": "", "negative": {"family": "f", "hypothesis": "h", "scope": "s", "outcome": "o", "confidence": "solid"}}
    p = Path(tempfile.mkdtemp()) / "90.json"
    run = lambda c: (p.write_text(json.dumps(c)), subprocess.run([sys.executable, str(ROOT / "swarm" / "check_card.py"), str(p)],  # noqa: E731
                                                                capture_output=True, text=True))[1]
    assert run(card).returncode == 0
    bad = run(dict(card, negative={"family": "f"}))
    assert bad.returncode and "lacks" in bad.stderr
    assert run(dict(card, verdict="untestable", negative={})).returncode == 0


if __name__ == "__main__":
    _runner.run(globals())
