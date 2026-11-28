"""Planted test for idea 182: the key restarts at every word (k[place in word] + d[word])."""
import importlib.util
import _runner  # noqa: F401
from pathlib import Path

from kryptos import K4
from kryptos import idea182_words as W
from kryptos.round9 import keyword_alphabet

ROOT = Path(__file__).resolve().parent.parent


def attack(name):
    spec = importlib.util.spec_from_file_location("__main__x", ROOT / "attacks" / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_splits_have_enough_checks():
    assert len(W.SEGS) == 16
    assert all(10 <= len(c) <= 14 for c in W.CHECKS)


def test_planted_messages_found_and_read():
    A = attack("182_key_restarts_each_word.py")
    decoys = [(w, keyword_alphabet(w)) for w in ("KRYPTOS", "MEDUSA", "ABSCISSA", "BERLIN", "EGYPT")]
    for n, spec in enumerate(A.PLANTS):
        p = A.make_plant(spec, 500 + n)
        found, kok, same, line = A.run_plant(p, decoys + [(p["word"], p["m"])])
        assert found and kok, line
        assert same >= (95 if p["rule"] == "step" else 80), line


def test_gate_d0_kills_plain_split_on_k4():
    assert W.gate_d0(K4, W.SEGS[0][1])          # T at place 4: V against R
    words = "HE WALKED SLOWLY FROM THE EAST NORTHEAST CORNER OF THE SQUARE TOWARD THE OLD BERLIN CLOCK WHERE THE LETTER WAS HIDDEN".split()
    ct = W.encipher(words, keyword_alphabet("SHADOW"), "M/M", "vig", list(range(3, 14)), [0] * len(words))
    assert not W.gate_d0(ct, W.SEGS[0][1])


if __name__ == "__main__":
    _runner.run(globals())
