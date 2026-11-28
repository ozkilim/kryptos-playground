"""Planted tests for idea 180: a visible property of the carved letter picks one of two repeating-key systems."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea180_holes as H
from kryptos.ciphers.substitution import AZ
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97, streams


def _message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def _fits(ct, alphabet, min_checks=2):
    """{(mask name, class): best (checks, layout, form, counting, period)} for one alphabet."""
    ml = H.masks(ct)
    parts, labels, buckets = H.compile_masks(ml, min_checks)
    cl = "".join(ct[i] for i in H.POS)
    best = {}
    for lay, form, k, _, _ in streams(alphabet, H.PL, cl):
        for pid in H.hits(k, buckets):
            for mi, cls, counting, p in labels[pid]:
                rec = (parts[pid][0], lay, form, counting, p)
                if rec > best.get((ml[mi][0], cls), (0,)):
                    best[ml[mi][0], cls] = rec
    return best, dict(ml)


def test_masks_of_k4():
    ml = H.masks(K4)
    assert len(ml) == 60
    name, bits = ml[0]
    assert name == "loop: K4 letter" and sum(bits) == sum(ch in "ABDOPQR" for ch in K4)
    assert sum(bits[i] for i in H.POS) == 7          # R Q Q P R in FLRVQQPRNGKSS, P P in NYPVTTMZFPK
    src = H.sources(K4)
    assert all(len(v) == 97 for v in src.values())


def test_planted_fixed_mask():
    """Mask from the tableau cell behind each letter; both systems on one keyword alphabet."""
    rng = random.Random(3)
    m = keyword_alphabet("PALIMPSEST")
    name = "loop: tableau cell, same row and column +0"
    bits = dict(H.masks(K4))[name]
    s0, s1 = H.System(m, "M/M", "vig", "all", 5), H.System(m, "M/AZ", "beau", "own", 2)
    pt = _message(rng)
    keys = [{r: rng.randrange(26) for r in range(s.p)} for s in (s0, s1)]
    ct = H.encrypt_fixed(pt, bits, (s0, s1), keys)
    best, masks = _fits(ct, m)
    assert best[name, 0][1:] == ("M/M", "vig", "all", 5)
    assert best[name, 1][1:] == ("M/AZ", "beau", "own", 2)
    assert H.learn_keys(ct, masks[name], (s0, s1))
    got, free = H.decode(ct, masks[name], (s0, s1))
    assert sum(a == b for a, b in zip(got, pt)) >= 95
    wrong, _ = _fits(ct, keyword_alphabet("ABSCISSA"))
    assert (name, 0) not in wrong


def test_planted_self_mask():
    """Mask = straight strokes of the cipher letter itself: the encoder must pick the system that keeps the
    mask true; the reader needs no key for the choice."""
    rng = random.Random(5)
    cset = H.CLASSIFIERS["straight"]
    s0 = H.System(keyword_alphabet("KRYPTOS"), "M/M", "vig", "own", 2)
    s1 = H.System(AZ, "AZ/AZ", "beau", "own", 3)
    for _ in range(5000):
        pt = _message(rng)
        keys = [{r: rng.randrange(26) for r in range(s.p)} for s in (s0, s1)]
        r = H.encrypt_self(pt, cset, (s0, s1), keys)
        if r and 6 <= sum(r[1][i] for i in H.POS) <= 18:
            break
    ct, bits = r
    assert bits == tuple(1 if ch in cset else 0 for ch in ct)
    best, masks = _fits(ct, AZ)
    assert best["straight: K4 letter", 0][1:] == ("KR/KR", "vig", "own", 2)
    assert best["straight: K4 letter", 1][1:] == ("AZ/AZ", "beau", "own", 3)
    assert H.learn_keys(ct, bits, (s0, s1))
    assert H.decode(ct, bits, (s0, s1))[0] == pt


def test_k4_small_tier_has_no_fit():
    """On the A-Z / KRYPTOS tableaux no mask lets both classes fit with even one spare check each."""
    best, _ = _fits(K4, AZ, min_checks=1)
    names = {n for n, _ in best}
    assert not any((n, 0) in best and (n, 1) in best for n in names)


if __name__ == "__main__":
    _runner.run(globals())
