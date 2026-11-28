"""Planted tests for idea 183: route feedback (the key letter is the letter at the partner cell of a grid
rotation, column route or decimation)."""
import random
import _runner  # noqa: F401

from kryptos import CRIBS, K4
from kryptos import idea183_route as R
from kryptos import idea143_chains as H
from kryptos.ciphers.substitution import AZ, KRYPTOS_ALPHABET as KR
from kryptos.round9 import keyword_alphabet
from kryptos.round11 import english97

R.setup([5, 7, 8, 24])


def message(rng):
    pt = list(english97(rng))
    for i, ch in CRIBS.items():
        pt[i] = ch
    return "".join(pt)


def route(fam, name):
    return R.ALIAS[(fam, name)]


def fits(ct, A, B, K, form):
    """{route id: clue letters that fit} for the cipher-fed form, through the bit-parallel counter."""
    tab = R.cipher_keys(ct)
    keys = [cp.translate(tab).decode() for cp in R.ROUTE_CP]
    masks = R.make_masks(keys)
    req = R.required(ct, A, B, K, form)
    ms = [m for m in (masks.get((k, ch)) for k, ch in enumerate(req)) if m]
    pl = R.planes(ms)
    out = {}
    for g in R.bits(pl[4] | (pl[3] & (pl[2] | pl[1] | pl[0]))):
        out[g] = sum((pl[j] >> g & 1) << j for j in range(5))
        assert out[g] == sum(1 for a, b in zip(keys[g], req) if a == b)
    return out


def test_turn_is_k3s_quarter_turn():
    assert R.turn("ABCDEF", 3, "cw") == list("DAEBFC")
    assert R.turn("ABCDEF", 3, "ccw") == list("CFBEAD")
    assert R.turn("ABCDEFG", 3, "col") == list("ADGBECF")
    assert R.turn("ABCDEFG", 3, "bous") == list("ABCFEDG")
    assert R.turn("ABCDE", 3, "col", lead=2) == list("BECAD")
    assert sorted(R.turn(range(98), 24, "cw")) == list(range(98))


def test_cipher_fed_k3_rotation_recovered():
    rng = random.Random(1)
    r = route("double", (97, 24, "cw", 8, "cw", 0))
    part = R.ROUTES[r][2]
    ct, pt = R.encrypt_cfed(message(rng), part, KR, KR, KR, "vig", rng)
    assert all(pt[i] == ch for i, ch in CRIBS.items())
    got = fits(ct, KR, KR, KR, "vig")
    assert got.get(r) == 24 and all(R.ROUTE_CP[g] == R.ROUTE_CP[r] for g in got if got[g] == 24)
    assert R.decode_cfed(ct, part, KR, KR, KR, "vig") == pt
    assert R.gate(R.ROUTE_CP[r].translate(R.cipher_keys(ct)).decode(), [ct[i] for i in R.POS]) is not False
    assert not fits(K4, KR, KR, KR, "vig")


def test_cipher_fed_decimation_other_layout():
    rng = random.Random(2)
    m = keyword_alphabet("PALIMPSEST")
    for b in range(11, 40):
        r = route("decim97", (5, b))
        ct, pt = R.encrypt_cfed(message(rng), R.ROUTES[r][2], AZ, m, m, "beau", rng)
        if ct:
            break
    got = fits(ct, AZ, m, m, "beau")
    assert got.get(r) == 24 and all(R.ROUTE_CP[g] == R.ROUTE_CP[r] for g in got if got[g] == 24)
    assert R.decode_cfed(ct, R.ROUTES[r][2], AZ, m, m, "beau") == pt


def test_plain_fed_orbit_decoding():
    rng = random.Random(3)
    tab = R.plain_keys()
    r = next(r for r, (f, _, _) in enumerate(R.ROUTES)
             if f == "double" and 24 - R.ROUTE_CP[r].translate(tab).count(b"?") >= 9)
    m = keyword_alphabet("SHADOW")
    pt = message(rng)
    part = R.ROUTES[r][2]
    ct = R.encrypt_pfed(pt, part, m, AZ, m, "var")
    key = R.ROUTE_CP[r].translate(tab).decode()
    req = R.required(ct, m, AZ, m, "var")
    assert all(a == b for a, b in zip(key, req) if a != "?")
    text, bad = R.decode_pfed(ct, part, m, AZ, m, "var")
    assert bad == 0 and all(a == b for a, b in zip(text, pt) if a != "?") and text.count("?") < 60


def test_gate_and_hidden_alphabet():
    assert R.gate("AB" + "?" * 22, "XY" + "A" * 22) == 0
    # EASTNORTHEAST: the two E's of EAST.. with the same partner letter must give the same cipher letter
    assert R.gate("Q" + "?" * 8 + "Q" + "?" * 14, "X" + "A" * 8 + "Y" + "A" * 14) is False
    assert R.gate("Q" + "?" * 8 + "Q" + "?" * 14, "X" + "A" * 8 + "X" + "A" * 14) == 1
    rng = random.Random(4)
    al = "".join(rng.sample(AZ, 26))
    for w in (7, 8, 5, 24):
        r = route("single", ("cw", 97, w, 0))
        ct, pt = R.encrypt_cfed(message(rng), R.ROUTES[r][2], al, al, al, "vig", rng)
        if ct:
            break
    key = R.ROUTE_CP[r].translate(R.cipher_keys(ct)).decode()
    cl = "".join(ct[i] for i in R.POS)
    assert R.gate(key, cl) is not False
    status, wit = H.decide(R.hidden_rows(key, cl, "vig"), tries=3, try_nodes=4000, proof_nodes=60000)
    assert status == "ok"
    got = R.decode_cfed(ct, R.ROUTES[r][2], wit, wit, wit, "vig")
    assert all(got[i] == ch for i, ch in CRIBS.items())


if __name__ == "__main__":
    _runner.run(globals())
