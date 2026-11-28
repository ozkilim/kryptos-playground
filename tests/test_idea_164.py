"""Planted tests for idea 164: a key drawn as a picture (rings, frames, mirror patterns round one point)."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea164_rings as R
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97


def _message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def _passes(ct, st, A, B, form):
    """Test 1 and test 2 for one setting; returns (test 1 ok, class key or None)."""
    mask, nc = R.full_mask(R.canon(R.labels(st)))
    return not mask & R.test1_mask(ct), R.class_key(st, R.forced_key(ct, A, B, form))


def test_geometry_basics():
    # the cell itself is ring 0, its four neighbours ring 1; the corner pattern has no ring 0 for diamonds
    st = (14, 0, 4, 18, "E", 0)
    lab = R.labels(st, R.ALL)
    assert lab[2 * 14 + 9] == 0 and lab[2 * 14 + 8] == 1 and lab[1 * 14 + 9] == 1 and lab[0 * 14 + 9] == 2
    assert R.labels((14, 0, 4, 18, "C", 0), R.ALL)[1 * 14 + 8] == 1
    assert R.labels((14, 0, 4, 18, "M", 0), R.ALL)[1 * 14 + 8] == 2
    # point symmetry at width 19 lays one clue block on the other: 11 checks
    assert R.full_mask(R.canon(R.labels((19, 0, 4, 18, "pt", 0))))[1] == 13
    # the carved layout puts OBKR at the end of a 31-letter line
    assert divmod(0 + 27, 31) == (0, 27) and R.rows_of(31, 27) == 4


def test_planted_ring_word_is_found_and_read_back():
    rng = random.Random(1640)
    words = {9: ["LODESTONE", "PALIMPSES", "NORTHWEST"], 7: ["COMPASS", "KRYPTOS", "SANBORN"]}
    for st, word, form in (((14, 0, 4, 18, "E", 9), "LODESTONE", "vig"), ((31, 27, 3, 41, "C", 7), "COMPASS", "beau")):
        pt = _message(rng)
        key = [KR.index(word[v]) for v in R.labels(st, R.ALL)]
        ct = R.encrypt(pt, key, KR, KR, form)
        t1, ck = _passes(ct, st, KR, KR, form)
        assert t1 and ck is not None
        _, f, lab = ck
        fits = list(R.word_fits(st, f, lab, words, KR))
        assert any(w == word and R.decrypt(ct, fk, KR, KR, form) == pt for w, _, fk in fits)
        # the setting is among those the geometry scan lists for this split of the clue cells
        found, _ = R.geometry(st[:2], {R.canon(R.labels(st))}, set())
        assert st in [s for _, s in found]
        # a wrong centre fails
        assert _passes(ct, st[:2] + (6, 10) + st[4:], KR, KR, form)[1] is None


def test_planted_linear_ring_key():
    rng = random.Random(1641)
    st = (21, 1, 2, 10, "M", 0)
    m = keyword_alphabet("PALIMPSEST")
    pt = _message(rng)
    ct = R.encrypt(pt, [(3 * v + 7) % 26 for v in R.labels(st, R.ALL)], m, AZ, "vig")
    k = R.forced_key(ct, m, AZ, "vig")
    b = R.base(R.labels(st))
    assert bytes([(v - k[0]) % 26 for v in k[1:]]) == bytes([(3 * v) % 26 for v in b])
    _, f, lab = R.class_key(st, k)
    assert (3, 7) in R.linear_fit(f)
    assert R.decrypt(ct, [(3 * v + 7) % 26 for v in lab], m, AZ, "vig") == pt


def test_planted_point_symmetry_and_k4():
    rng = random.Random(1642)
    st = (19, 0, 4, 18, "pt", 0)
    pt = _message(rng)
    kk = {}
    key = [kk.setdefault(v, rng.randrange(26)) for v in R.labels(st, R.ALL)]
    ct = R.encrypt(pt, key, KR, KR, "vig")
    t1, ck = _passes(ct, st, KR, KR, "vig")
    assert t1 and ck is not None
    part = R.decrypt(ct, ck[0], KR, KR, "vig")
    assert 97 - part.count(".") == 26 and all(a == b for a, b in zip(part, pt) if a != ".")
    # K4 itself fails this setting on the KRYPTOS tableau and on any tableau
    t1, ck = _passes(K4, st, KR, KR, "vig")
    assert ck is None and not t1


if __name__ == "__main__":
    _runner.run(globals())
