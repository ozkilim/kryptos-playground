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


def test_panel_and_critic_prompts():
    m = read_manifest()
    if m is None:
        return
    assert (ROOT / m["prompts"]["critic"]).exists()
    c = (ROOT / m["prompts"]["critic"]).read_text()
    assert all("{{%s}}" % k in c for k in ("N", "PROPOSED", "DONE", "SWARM")) and "CLASSES.md" in c
    panel = m.get("ideators") or {k.split(".", 1)[1]: v for k, v in m.items() if k.startswith("ideators.")}
    assert set(panel) == {"sculptor", "officer", "statistician", "outsider"}
    for name, cfg in panel.items():
        text = (ROOT / cfg["prompt"]).read_text()
        assert all("{{%s}}" % k in text for k in ("N", "QUEUE", "SWARM")), name
        assert "idea generator" in text and "propose --title" in text, name
    assert {"class-closed", "class-open", "class-undecided"} <= set(m["result"]["verdicts"])


def test_judge_on_structural_cards_and_the_class_registry():
    sys.path.insert(0, str(ROOT / "swarm"))
    import check_card
    import record
    neg = {"family": "f", "hypothesis": "h", "scope": "s", "outcome": "Closed: o", "confidence": "solid"}
    cls = {"name": "routes then one alphabet", "proof": "exact", "planted": "3/3 planted members accepted",
           "definition": "Every reading order from the 14 route families on the carved rows, followed by any single-alphabet substitution.",
           "stops": "no more single route + simple substitution ideas"}
    card = {"id": 200, "title": "t", "verdict": "class-closed", "negative": neg, "class": cls}
    assert check_card.problems(card) == []
    assert check_card.problems(dict(card, **{"class": dict(cls, planted="2/3")}))          # a missed planted member
    assert check_card.problems(dict(card, **{"class": dict(cls, definition="all ciphers")}))
    assert check_card.problems(dict(card, **{"class": dict(cls, proof="statistical")}))     # no false positive rate
    assert check_card.problems(dict(card, **{"class": {}}))
    assert check_card.problems(dict(card, verdict="class-open"))                            # no survivors given
    assert check_card.problems(dict(card, verdict="class-open", **{"class": dict(cls, survivors="12, e.g. route 3")})) == []
    assert check_card.problems(dict(card, verdict="dead"))                                  # class entry, method verdict
    reg = record.classes([card, {"id": 1, "verdict": "dead"}, dict(card, id=201, verdict="class-undecided")])
    assert [(r["idea"], r["status"]) for r in reg] == [(200, "closed"), (201, "undecided")]
    text = record.classes_text(reg)
    assert "## Closed" in text and "routes then one alphabet" in text and text.count("(none yet)") == 1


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
