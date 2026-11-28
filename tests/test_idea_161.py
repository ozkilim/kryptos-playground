"""Planted tests for idea 161: a rounded sine wave (clock hand), two hands, and a triangle wave as the key."""
import importlib.util
import math
import random
import _runner  # noqa: F401
from pathlib import Path

from kryptos import CRIBS, K4
from kryptos import idea161_wave as W
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import POS

ROOT = Path(__file__).resolve().parent.parent


def attack():
    spec = importlib.util.spec_from_file_location("__main__x", ROOT / "attacks" / "161_sine_clock_hand_key.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_precheck_never_rejects_a_true_wave_and_fit_finds_it():
    rng = random.Random(5)
    for variant in ("line", "carved", "k4rows"):
        plan = W.PLANS[variant]
        for _ in range(40):
            A, T = rng.uniform(1, 13), rng.uniform(4, 200)
            c, ph = rng.random() * 26, rng.random() * 7
            k = [math.floor(c + A * math.sin(2 * math.pi * x / T + ph)) % 26 for x in plan["xs"]]
            assert W.precheck(k, plan), (variant, A, T)
    m = attack()
    for _ in range(6):
        ph = rng.random() * 7
        k = [math.floor(3.3 + 12.5 * math.sin(2 * math.pi * x / 24 + ph)) % 26 for x in W.PLANS["line"]["xs"]]
        ok, hits, opened = m.sine_stream(k, "line")
        assert ok and hits, (ok, hits, opened, k)
    noise = [rng.randrange(26) for _ in POS]
    assert m.sine_stream(noise, "line") == (False, [], 0)


def test_planted_clock_hand_is_read_back():
    m = attack()
    rng = random.Random(161)
    alphas = [(w, keyword_alphabet(w)) for w in ("SHADOW", "PALIMPSEST", "ABSCISSA", "BERLIN")]
    m.TWO = {12: m.TWO[12]}
    for kind, variant in (("sine", "line"), ("sine", "carved"), ("two", "line"), ("tri", "line")):
        ct, cribs, pt, want = m.plant(rng, alphas, kind, variant)
        name, alpha, lay, form = want[:4]
        k = next(k for la, fo, k in W.key_streams(alpha, [pt[i] for i in POS], [ct[i] for i in POS]) if (la, fo) == (lay, form))
        hits = m.sine_stream(k, variant)[1] if kind == "sine" else m.small_stream(k, (kind,))[1]
        assert hits, (kind, variant)
        best = max(sum(a == b for a, b in zip(r[1], pt)) for h in hits for r in m.readings(ct, want[:4] + h))
        assert best >= 60, (kind, best)


def test_k4_base_tableaux_have_no_wave():
    m = attack()
    m.init(K4, CRIBS)
    n, passed, hits, opened = m.work_sine([("(A-Z)", W.AZ), ("KRYPTOS", W.KRYPTOS_ALPHABET)])
    assert n == 54
    assert not hits and not opened


if __name__ == "__main__":
    _runner.run(globals())
