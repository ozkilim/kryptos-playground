"""Idea 178: the cipher panel as a 26-row chart. A message written the chart's way (plain letter = row
label, place = column) must be found at 24/24 on its clue places and read back; the same for the reverse
role; and K4 itself must not pass."""
import random

import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea178_panel_chart as H


def test_layout():
    G = H.grids(K4)
    assert len(G) == 6
    g = G[(H.PANELS[0], "left")]
    assert "".join(g[0][:6]) == "EMUFPH" and "".join(c for r in g[24:] for c in r).endswith(K4)
    assert all(not c for r in G[(H.PANELS[1], "left")][25:] for c in r)
    # tableau row A stands at cipher-panel row 1, Z at row 26
    lab = H.row_labellings()[("A-Z", "down", 0)]
    assert lab["A"] == 1 and lab["Z"] == 26 and len(H.K4_CELLS) == 97 and H.K4_CELLS[0][:2] == (24, 27)


def _plant(role, pn, al, lab, lines, seed):
    rng = random.Random(seed)
    labs = H.row_labellings() if role == "forward" else H.col_labellings()
    for _ in range(400):
        o = rng.randrange(len(H.TEXT) - 97)
        pt = H.TEXT[o:o + 97]
        ct = H.encipher(lambda c: (role, H.grids(c)[(pn, al)], labs[lab]), lines, pt)
        if ct:
            return pt, ct
    raise AssertionError("could not plant")


def test_forward_planted_and_k4():
    lab = ("A-Z", "down", 0)
    desc = ("(a*i+b) mod w", 2, 5, 31)
    lines = dict(H.schedules("forward", "left", True))[desc]
    pt, ct = _plant("forward", H.PANELS[1], "left", lab, lines, 1)
    cribs = {i: pt[i] for i in CRIBS}
    ch = H.fwd_chart(H.grids(ct)[(H.PANELS[1], "left")], H.row_labellings()[lab], ())
    S = H.clue_sets(ch, ct, cribs)
    assert all(lines[i] in S[i] for i in cribs)
    text, dead, sc = H.decode(ch, lines, ct, cribs)
    assert dead == 0 and sum(a == b for a, b in zip(text, pt)) >= 75
    # K4 with the same setting fails
    ch4 = H.fwd_chart(H.grids(K4)[(H.PANELS[1], "left")], H.row_labellings()[lab], ())
    S4 = H.clue_sets(ch4, K4, CRIBS)
    assert sum(lines[i] in S4[i] for i in CRIBS) < 10


def test_keyword_planted_found_by_word_search():
    lab = ("A-Z", "down", 0)
    kmap = H.key_maps("forward")[("header shift", 1)]
    word = "SHADOW"
    lines = [kmap[word[i % 6]][0] for i in range(97)]
    pt, ct = _plant("forward", H.PANELS[2], "left", lab, lines, 2)
    cribs = {i: pt[i] for i in CRIBS}
    ch = H.fwd_chart(H.grids(ct)[(H.PANELS[2], "left")], H.row_labellings()[lab], ())
    trie = H.tries(["SHADOW", "SHADES", "BERLIN", "CLOCKS", "MARKET", "PALACE"])
    st = [0, [], 0, []]
    free, found = H.word_search(H.clue_sets(ch, ct, cribs), kmap, trie[6], 6, st)
    assert free == 24 and st[0] == 24 and max(found) == (24, "SHADOW")


def test_reverse_planted():
    lab = ("A-Z", "left-to-right", 0)
    desc = ("base+(a*i+b) mod h", 1, 7, 24, 0)
    lines = dict(H.schedules("reverse", "left", True))[desc]
    pt, ct = _plant("reverse", H.PANELS[1], "left", lab, lines, 3)
    cribs = {i: pt[i] for i in CRIBS}
    ch = H.rev_chart(H.grids(ct)[(H.PANELS[1], "left")], H.col_labellings()[lab], ())
    S = H.clue_sets(ch, ct, cribs)
    assert all(lines[i] in S[i] for i in cribs)
    text, dead, sc = H.decode(ch, lines, ct, cribs)
    assert dead == 0 and sum(a == b for a, b in zip(text, pt)) >= 75


if __name__ == "__main__":
    _runner.run(globals())
