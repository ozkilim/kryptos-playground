"""Planted tests for idea 166: a phrase numbered in alphabetical order, the numbers used as shifts."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS
from kryptos import idea166_ranks as R
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97, streams


def _message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def _forced(ct, lay, form, m):
    k = [x for l2, f2, x, _, _ in streams(m, R.PL, R.clue_letters(ct)) if l2 == lay and f2 == ("vig" if form == "var" else form)][0]
    return [(-x) % 26 for x in k] if form == "var" else k


def test_numbering_by_hand():
    assert [x + 1 for x in R.ranks("BETWEEN")] == [1, 2, 6, 7, 3, 4, 5]
    assert [x + 1 for x in R.ranks("BETWEEN", True)] == [1, 4, 6, 7, 3, 2, 5]
    assert R.line_ranks("BETWEENBETWEEN", 7) == R.ranks("BETWEEN") * 2
    assert sorted(R.ranks("SLOWLYDESPARATLYSLOWLY")) == list(range(22))


def test_planted_k3_phrase_of_60_on_kryptos_is_found_and_read_back():
    rng = random.Random(166)
    T = R.core_texts()[0]
    s, n = 63 + 370 + 40, 60                       # a K3 plaintext phrase
    pt = _message(rng)
    kv = dict(T.keys(s, n, (0,)))[0]
    ct = R.crypt(pt, kv, 1, "KR/KR", "vig", decrypt=False)
    want = R.stream_diffs(_forced(ct, "KR/KR", "vig", R.AZ))
    found = [(a, ln, var) for a in range(s - 15, s + 15) for ln in (59, 60, 61) for var, k2 in T.keys(a, ln)
             if R.diffs(k2, ln) == want]
    assert found == [(s, 60, 0)]
    cnt, const = R.match_count(_forced(ct, "KR/KR", "vig", R.AZ), [kv[j] % 26 for j in R.IDX[n]])
    assert (cnt, const) == (24, 1)
    assert R.crypt(ct, kv, const, "KR/KR", "vig") == pt


def test_planted_word_and_line_numberings_on_a_keyword_tableau():
    rng = random.Random(1661)
    m = keyword_alphabet("PALIMPSEST")
    for ti, s, n, var, lay, form in ((3, 8, 53, 11, "M/M", "beau"), (4, 312, 80, 5, "AZ/M", "var"),
                                     (1, 100, 97, 3, "M/KR", "vig")):
        T = R.core_texts()[ti]
        kv = dict(T.keys(s, n, (var,)))[var]
        pt = _message(rng)
        ct = R.crypt(pt, kv, 0, lay, form, m, decrypt=False)
        k = _forced(ct, lay, form, m)
        assert R.diffs(kv, n) == R.stream_diffs(k)
        assert R.crypt(ct, kv, 0, lay, form, m) == pt
        wrong = dict(T.keys(s + 1, n, (var,)))[var]
        assert R.match_count(k, [wrong[j] % 26 for j in R.IDX[n]])[0] < 20


def test_text_free_tests_pass_true_numberings_and_reject_k4_like_noise():
    rng = random.Random(1662)
    m = keyword_alphabet("ABSCISSA")
    pt = _message(rng)                              # the message numbers itself
    ct = R.crypt(pt, R.ranks(pt), 1, "M/M", "beau", m, decrypt=False)
    assert R.self_numbering(_forced(ct, "M/M", "beau", m)) == 7
    ct = R.crypt(pt, R.ranks(pt, True), 0, "M/M", "var", m, decrypt=False)
    assert R.self_numbering(_forced(ct, "M/M", "var", m)) == 7
    for n in (27, 31, 42, 52, 53, 78, 97):          # any numbering of n survives at n
        kv = list(range(n))
        rng.shuffle(kv)
        k = [(kv[j] + 5) % 26 for j in R.IDX[n]]
        early, late = R.perm_lengths(k)
        assert n in early if n < 53 else (late > 0 and R.perm_ok(k, n))
    noise = [rng.randrange(26) for _ in range(24)]
    assert not [n for n in R.perm_lengths(noise)[0] if 34 <= n <= 48]
    assert not R.perm_ok([3, 3, 3, 4], 40) and R.perm_ok([3, 3, 4, 4], 28) and not R.perm_ok([3, 3, 9, 9], 28)


if __name__ == "__main__":
    _runner.run(globals())
