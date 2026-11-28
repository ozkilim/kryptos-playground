"""Planted test for idea 172: the World Clock plates as a code book (carved letter picks a city on a
facet, the city gives the plain letter)."""
import random
import _runner  # noqa: F401

from kryptos import idea172_codebook as C


def test_plates_load():
    assert len(C.PLATES["89"]) == 24 and len(C.PLATES["97"]) == 24
    assert C.PLATES["89"][0]["top"][:2] == ["AMSTERDAM", "BERLIN"]
    assert "BRUSSEL" in C.PLATES["89"][0]["top"]            # umlaut dropped
    assert "TEHERAN" in C.PLATES["89"][2]["bottom"]         # '+' mark dropped
    assert len(C.SCHEDS) == 24 * 24 + 23 * 24


def test_planted_code_is_found():
    rng = random.Random(172)
    p = C.plant("97", "both", "L1", "LAST", "lin", rng)
    assert p and len(p["pt"]) == 97
    pset, mode, g, h, sname = p["setting"]
    assert C.decode(p["ct"], pset, mode, g, h, dict(C.SCHEDS)[sname]) == p["pt"]
    C.init([("plant", p["ct"], "".join(p["pt"][i] for i in C.POS)),
            ("K4", C.K4, "".join(C.CRIBS[i] for i in C.POS))], [])
    _, res, _ = C.feas_work((pset, mode, g))
    assert res["plant"][0] == 97 and res["K4"][0] < 60
    _, res, _ = C.clue_work((pset, mode, g, h))
    assert res[("plant", True)][0] == 24 and res[("plant", False)][0] == 24
    assert res[("K4", False)][0] < 12


if __name__ == "__main__":
    _runner.run(globals())
