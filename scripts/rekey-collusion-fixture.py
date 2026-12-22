"""Write python/fixtures/rekey-collusion.json for the Challenge tests.

The values come from py_ecc 8.0.0, an independent BLS12-381 library, and plain Python integers.
Nothing here reads the lab's code or the kit's code. The six published encodings per group are
copied from the zkcrypto/bls12_381 test vector files, whose entry i is [i]G.

    python3 -m pip install py_ecc==8.0.0
    python3 scripts/rekey-collusion-fixture.py g1_compressed_valid_test_vectors.dat \
        g2_compressed_valid_test_vectors.dat > python/fixtures/rekey-collusion.json
"""
import hashlib
import json
import sys

from py_ecc.bls.point_compression import FQ2, b2 as TWIST_B, compress_G1, compress_G2, modular_squareroot_in_FQ2
from py_ecc.optimized_bls12_381 import G1, G2, curve_order as r, field_modulus as p, is_inf, multiply


def scalar(label):
    return int.from_bytes(hashlib.sha256(("rekey-relay fixture " + label).encode()).digest(), "big") % r


def g1(k):
    return compress_G1(multiply(G1, k)).to_bytes(48, "big").hex()


def g2(k):
    z1, z2 = compress_G2(multiply(G2, k))
    return (z1.to_bytes(48, "big") + z2.to_bytes(48, "big")).hex()


def h32(k):
    return k.to_bytes(32, "big").hex()


a, b = scalar("bbs98 alice a"), scalar("bbs98 bob b")
a1, a2 = scalar("afgh alice a1"), scalar("afgh alice a2")
b1, b2 = scalar("afgh bob b1"), scalar("afgh bob b2")
rk = b * pow(a, -1, r) % r

# A point on the G2 curve that is NOT in the order-r subgroup: the first x = (n, 1) with a point.
n = 1
while True:
    x = FQ2([n, 1])
    y = modular_squareroot_in_FQ2(x * x * x + TWIST_B)
    if y is not None:
        point = (x, y, FQ2([1, 0]))
        if not is_inf(multiply(point, r)):
            z1, z2 = compress_G2(point)
            off_subgroup = (z1.to_bytes(48, "big") + z2.to_bytes(48, "big")).hex()
            break
    n += 1
# The first x = (m, 1) with no point on the curve.
m = 1
while modular_squareroot_in_FQ2(FQ2([m, 1]) * FQ2([m, 1]) * FQ2([m, 1]) + TWIST_B) is not None:
    m += 1
not_on_curve = (bytes([0x80]) + (1).to_bytes(47, "big") + m.to_bytes(48, "big")).hex()
# The generator of G2 written with the real part of x plus p: a valid point in a
# non-canonical encoding, so only the check "each coordinate is below p" refuses it.
z1, z2 = compress_G2(G2)
too_big = z1.to_bytes(48, "big") + (z2 + p).to_bytes(48, "big")

vectors = [open(path, "rb").read() for path in sys.argv[1:3]]
pick = (0, 1, 2, 3, 100, 999)

fixture = {
    "source": "Fixed scalars are SHA-256('rekey-relay fixture ' + label) mod r. Points and encodings from py_ecc. "
              "The generator encodings equal the published zkcrypto/bls12_381 compressed test vectors [1]G and [2]G.",
    "computed_with": "py_ecc 8.0.0 (optimized_bls12_381, bls.point_compression) and Python 3 integers, "
                     "scripts/rekey-collusion-fixture.py",
    "order_hex": h32(r),
    "g1_generator": g1(1),
    "g1_double": g1(2),
    "g2_generator": g2(1),
    "g2_double": g2(2),
    "published": {
        "source": "zkcrypto/bls12_381, src/tests/g1_compressed_valid_test_vectors.dat and "
                  "g2_compressed_valid_test_vectors.dat: entry i is the compressed encoding of [i]G "
                  "(src/tests/mod.rs). Six entries copied.",
        "g1": {str(i): vectors[0][48 * i:48 * i + 48].hex() for i in pick},
        "g2": {str(i): vectors[1][96 * i:96 * i + 96].hex() for i in pick},
    },
    "bbs98": {
        "alice_key": h32(a),
        "bob_key": h32(b),
        "rekey": h32(rk),
        "alice_public_key": g1(a),
        "alice_key_plus_order": h32(a + r),
        "inverse_of_alice_key": h32(pow(a, -1, r)),
        "bob_key_times_rekey": h32(b * rk % r),
    },
    "afgh": {
        "alice_a1": h32(a1),
        "alice_a2": h32(a2),
        "bob_b1": h32(b1),
        "bob_b2": h32(b2),
        "rekey": g2(a1 * b2 % r),
        "weak_key": g2(a1),
        "rekey_scaled_by_b2": g2(a1 * b2 * b2 % r),
        "bob_acceptance_point": g2(b2),
        "inverse_of_b2": h32(pow(b2, -1, r)),
    },
    "g2_invalid": {
        "off_subgroup": off_subgroup,
        "not_on_curve": not_on_curve,
        "x_not_below_p": too_big.hex(),
        "identity": (bytes([0xC0]) + bytes(95)).hex(),
    },
}
json.dump(fixture, sys.stdout, indent=2)
print()
