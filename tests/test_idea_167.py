"""Planted test for idea 167: a sorted key that only moves forward (as simple as ABC)."""
import random
import _runner  # noqa: F401

from kryptos import K4
from kryptos import idea167_sorted as S
from kryptos.round9 import keyword_alphabet

PT = ("HEWALKEDSLOWLYFROMTHE" + "EASTNORTHEAST" + "CORNEROFTHESQUARETOWARDTHEOLD" + "BERLINCLOCK"
      + "WHERETHELETTERWASHIDDEN")
DECOYS = [(w, keyword_alphabet(w)) for w in ("KRYPTOS", "MEDUSA", "ABSCISSA", "BERLIN", "EGYPT")]


def test_stretched_alphabet_key_found_and_read():
    m = keyword_alphabet("SHADOW")
    ct = S.encipher(PT, m, "M/M", "vig", "own order", "up", [ord(c) - 65 for c in S.stretched_key(97)])
    S.init([("plant", ct), ("K4", K4)])
    hists, keeps = S.work(DECOYS + [("SHADOW", m)])
    hit = [h for h in keeps[0] if h[0] == 0 and h[5:10] == (m, "M/M", "vig", "own order", "up")]
    assert hit and hit[0][3] == 13
    assert not [h for h in keeps[1] if h[0] <= 1 or h[1] == 0]          # K4 does not pass on these
    score, text, key = S.read(ct, m, "M/M", "vig", "own order", "up", "no wrap")
    assert sum(a == b for a, b in zip(text, PT)) >= 90 and score > -5.1


def test_sorted_text_key_on_other_reading():
    m = keyword_alphabet("PALIMPSEST")
    key = S.sorted_text_key("BETWEENSUBTLESHADINGANDTHEABSENCEOFLIGHTLIESTHENUANCEOFIQLUSIONITWASTOTALLYINVISIBLEHOWSTHATPOSSIBLE")
    ct = S.encipher(PT, m, "AZ/M", "beau", "M letter in AZ order", "up", [ord(c) - 65 for c in key])
    S.init([("plant", ct)])
    _, keeps = S.work(DECOYS + [("PALIMPSEST", m)])
    assert [h for h in keeps[0] if h[0] == 0 and h[5:10] == (m, "AZ/M", "beau", "M letter in AZ order", "up")]
    score, text, _ = S.read(ct, m, "AZ/M", "beau", "M letter in AZ order", "up", "no wrap")
    assert sum(a == b for a, b in zip(text, PT)) >= 85


def test_measure_counts_descents():
    v = bytes([1, 1, 2, 5, 5, 9, 9, 9, 12, 20, 20, 21, 25, 0, 0, 3, 2, 4, 4, 4, 8, 8, 9, 9])
    up, down = S.measure(v)
    assert up == (2, 1, 0, 13)       # the wrap between the blocks and one descent at the row break
    assert down[0] == 11


def test_hidden_alphabet_search_accepts_true_members_and_rejects_k4():
    rng = random.Random(167)
    m = list(S.AZ)
    rng.shuffle(m)
    ct = S.encipher(PT, "".join(m), "AZ/M", "vig", "own order", "up", [ord(c) - 65 for c in S.stretched_key(97)])
    cl = [ct[i] for i in S.POS]
    ok, sol, _ = S.hidden_decide(cl, "ctX/AZ", "vig", "up", 0, "all", cap=3000)
    assert ok and S.hidden_check(sol, cl, "ctX/AZ", "vig", "up", 0, "all")
    k4 = [K4[i] for i in S.POS]
    assert S.hidden_decide(k4, "same", "vig", "up", 0, "all", cap=3000)[0] is False     # S -> S forces key 0 late
    assert S.hidden_decide(k4, "ptX/KR", "vig", "up", 0, "all", cap=3000)[0] is False


if __name__ == "__main__":
    _runner.run(globals())
