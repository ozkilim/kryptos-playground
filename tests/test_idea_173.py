"""Planted test for idea 173: a key that steps only at descents of the message."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS
from kryptos import idea173_descent as D
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ALPHAS = [(w, keyword_alphabet(w)) for w in ["SHADOW", "MEDUSA", "PALIMPSEST", "ABSCISSA", "BERLIN", "LODESTONE"]]


def _text(rng):
    t = list(english97(rng))
    for i, ch in CRIBS.items():
        t[i] = ch
    return "".join(t)


def test_step_pattern_of_the_clue():
    # EASTNORTHEAST in A-Z order steps at A, N, H, E, A
    d = D.plain_runs(D.index(AZ))
    runs = {e[3][:13] for es in d.values() for e in es if e[0] == (0, 0, 1) and e[2] == 0}
    assert runs == {(0, 1, 1, 1, 2, 2, 2, 2, 3, 4, 5, 5, 5)}


def test_planted_descent_keys_found_and_read():
    rng = random.Random(1730)
    m = ALPHAS[2][1]
    word = tuple(m.index(c) for c in "LANTERN")
    cases = [(m, "vig", AZ, (0, 0, 1), "P", 0, ("prog", 1), 5),
             (m, "beau", m, (0, 4, 0), "P", 0, ("word", 7, word), 3)]
    for a, form, order, strip, src, lag, rule, h in cases:
        pt = _text(rng)
        ct = D.encrypt(pt, a, a, form, order, strip, src, lag, rule, h)
        D.init([("plant", ct), ("noise", "".join(rng.choice(AZ) for _ in range(97)))])
        fits, hist, tested = D.scan_work(ALPHAS)
        assert tested > 0
        assert all(f[0] == "plant" for f in fits)
        hit = [f for f in fits if f[2] == a and f[3] == "M/M" and f[4] == form]
        assert hit
        texts = [r[1] for f in hit for rec in D.read_fit(ct, f[2], f[3], f[4], f[5]) for r in rec["reads"]]
        assert pt in texts


if __name__ == "__main__":
    _runner.run(globals())
