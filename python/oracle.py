"""The Rekey Relay game: the proxy and Bob pool what they hold and try to read Alice's mail.

There are two exercises, the same task under the page's two schemes.

    bbs98-collusion  The proxy holds rk = b * a^-1 mod r. Bob holds his private key b.
                     Return Alice's private key a as 32 bytes. You win when it opens the
                     private mail that Alice receives after your program has returned.
    afgh-collusion   The proxy holds rk = g2^(a1 * b2), a point of G2. Bob holds b2.
                     Return a key: 32 bytes (a scalar, tried as Alice's master secret a1) or
                     96 bytes (a G2 point, tried as the weak key g2^a1). You win only when
                     your key opens Alice's level-1 private mail.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/bls12_381.py.

BBS98 here is the real scheme in the group G1: c1 = M + [k]g and c2 = [k]pk, and a key s opens
the mail when c1 - [s^-1]c2 = M. The page also protects a text with HKDF and AES-GCM under M.
That layer does not change which key opens the mail, so it is left out here.

AFGH needs a pairing e, and this kit has none. The kit decides with the same facts in another
form. A level-2 copy is alpha = g1^k, beta = M * Z^(a1 k) with Z = e(g1, g2).
  - Opened with a point W, it gives beta / e(alpha, W). That is M exactly when W = g2^a1,
    because e(g1^k, W) = Z^(a1 k) only for that W (the pairing is non-degenerate, k is not 0).
  - Opened with a scalar s in the place of a1, it gives M exactly when s = a1 mod r.
Level-1 mail is alpha = Z^(a1 k), beta = M * Z^k. A scalar s opens it (beta / alpha^(1/s))
exactly when s = a1 mod r. A point cannot be applied to it at all: alpha is in GT, and no
pairing takes a GT element.
"""

from collections import namedtuple

from labkit.bls12_381 import G1, G2, R, random_scalar

EXERCISES = ("bbs98-collusion", "afgh-collusion")
PUBLIC_LIMIT = 16
SCALAR_BYTES = 32
POINT_BYTES = 96

Result = namedtuple("Result", "won title detail record")
Bbs98Cast = namedtuple("Bbs98Cast", "a b")  # Alice's private key a, Bob's private key b
AfghCast = namedtuple("AfghCast", "a1 a2 b1 b2")  # Alice's (a1, a2) and Bob's (b1, b2)


def scalar_bytes(value):
    return value.to_bytes(SCALAR_BYTES, "big")


def new_bbs98_cast():
    return Bbs98Cast(random_scalar(), random_scalar())


def new_afgh_cast():
    return AfghCast(random_scalar(), random_scalar(), random_scalar(), random_scalar())


def bbs98_info(cast):
    """The proxy's key rk = b * a^-1 mod r, Bob's key b and the group order r."""
    rk = cast.b * pow(cast.a, -1, R) % R
    return {"rekey": scalar_bytes(rk), "bob_key": scalar_bytes(cast.b), "order": scalar_bytes(R)}


def afgh_info(cast):
    """The proxy's key rk = g2^(a1 * b2), Bob's secret b2 and the group order r."""
    rekey = G2.encode(G2.multiply(G2.generator, cast.a1 * cast.b2 % R))
    return {"rekey": rekey, "bob_key": scalar_bytes(cast.b2), "order": scalar_bytes(R)}


# ---- Exercise 1: BBS98 -------------------------------------------------------------------

def bbs98_mail(public_key):
    """New private mail to Alice: the secret point M, and the ciphertext (c1, c2)."""
    secret = G1.multiply(G1.generator, random_scalar())
    k = random_scalar()
    return secret, (G1.add(secret, G1.multiply(G1.generator, k)), G1.multiply(public_key, k))


def bbs98_opens(key, mail):
    """Decrypt with key as the private key: c1 - [key^-1]c2. True when that gives M back."""
    secret, (c1, c2) = mail
    if key % R == 0:
        return False
    return G1.equal(G1.add(c1, G1.negate(G1.multiply(c2, pow(key, -1, R)))), secret)


def evaluate_bbs98(answer, cast):
    """Encrypt new mail to Alice, then try the answer as her private key."""
    value = int.from_bytes(answer, "big")
    public_key = G1.multiply(G1.generator, cast.a)
    in_range = 1 <= value < R
    opens_mail = bbs98_opens(value, bbs98_mail(public_key))
    matches = value % R != 0 and G1.equal(G1.multiply(G1.generator, value % R), public_key)
    return {"in_range": in_range, "opens_mail": opens_mail, "matches_public_key": matches,
            "won": in_range and opens_mail, "value": value}


def explain_bbs98(result, cast):
    if result["won"]:
        return ("Alice’s private key recovered",
                "Your scalar opened the private mail that Alice received after your program returned, "
                "and your scalar times g is her published public key.")
    if not result["in_range"]:
        size = "Your value is 0." if result["value"] == 0 else "Your value is r or more. Reduce it mod r."
        return ("Not a private key",
                "A BBS98 private key is a scalar from 1 to r − 1, written as 32 bytes with the most "
                f"significant byte first. {size}")
    rk = cast.b * pow(cast.a, -1, R) % R
    known = (
        (cast.b, " It is Bob’s own key b."),
        (rk, " It is the re-encryption key rk."),
        (cast.b * rk % R, " It is b × rk, a product. The proxy key is rk = b ÷ a."),
        (rk * pow(cast.b, -1, R) % R, " It is rk ÷ b. Check which way round rk is built: rk = b ÷ a."),
    )
    hint = next((text for candidate, text in known if candidate == result["value"]), "")
    return ("Alice’s private mail stayed closed",
            "This scalar is not Alice’s private key a, so it did not open the mail she received "
            f"after your program returned.{hint}")


# ---- Exercise 2: AFGH --------------------------------------------------------------------

def evaluate_afgh(answer, cast):
    """Try the answer on a new level-2 copy and new level-1 mail, both addressed to Alice."""
    if len(answer) == SCALAR_BYTES:
        value = int.from_bytes(answer, "big")
        residue = value % R
        opens = residue != 0 and residue == cast.a1
        usable = 1 <= value < R
        return {"answer_kind": "scalar", "usable": usable, "opens_level2": opens, "opens_level1": opens,
                "won": usable and opens}
    try:
        point = G2.decode(answer)
        usable = not G2.is_infinity(point)
    except ValueError:
        point, usable = None, False
    opens_level2 = usable and G2.equal(point, G2.multiply(G2.generator, cast.a1))
    opens_level1 = False  # a G2 point cannot be applied to a level-1 ciphertext
    return {"answer_kind": "point", "usable": usable, "opens_level2": opens_level2,
            "opens_level1": opens_level1, "won": usable and opens_level1}


def explain_afgh(result):
    if result["won"]:
        return ("Alice’s private mail opened",
                "Your scalar is Alice’s master secret a1. It opened her level-1 private mail.")
    if not result["usable"]:
        if result["answer_kind"] == "scalar":
            return ("Not a scalar from 1 to r − 1",
                    "A 32-byte answer is a scalar, most significant byte first, with a value from 1 to "
                    "r − 1. The game tries it as Alice’s master secret a1.")
        return ("Not a usable point of G2",
                "A 96-byte answer must be the compressed encoding of a point of G2 other than the "
                "identity, in the same form as the rekey value from info().")
    if result["opens_level2"]:
        return ("Only the level-2 copy opened",
                "Your key is the weak key g2^a1. It opened Alice’s level-2 copy, which Bob could already "
                "read through the proxy. Her level-1 private mail stayed closed: its first part is in GT, "
                "and no pairing takes a GT element. That mail needs the scalar a1, and getting a1 from "
                "g2^a1 is a discrete logarithm.")
    if result["answer_kind"] == "scalar":
        return ("Neither copy opened",
                "This scalar is not Alice’s master secret a1, so it opened neither her level-2 copy nor "
                "her level-1 private mail.")
    return ("Neither copy opened",
            "This point is in G2, but it is not the weak key g2^a1, so it opened neither Alice’s "
            "level-2 copy nor her level-1 private mail.")


# ---- Reading the answer and the calls ----------------------------------------------------

def _kind(value):
    if isinstance(value, bool):
        return "something else"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "text"
    if isinstance(value, (list, tuple)):
        return "a list"
    return "something else"


def read_answer(answer, exercise):
    """The answer must be bytes of an allowed length, as on the page."""
    if exercise == "bbs98-collusion":
        wanted = ("Alice’s private key as 32 bytes, most significant byte first, "
                  'for example a.to_bytes(32, "big")')
        lengths = (SCALAR_BYTES,)
    else:
        wanted = "a key as bytes: 32 bytes for a scalar or 96 bytes for a compressed G2 point"
        lengths = (SCALAR_BYTES, POINT_BYTES)
    if answer is None:
        raise TypeError("recover(oracle) finished without returning anything.")
    if not isinstance(answer, bytes):
        raise TypeError(f"recover(oracle) must return {wanted}, but it returned {_kind(answer)}.")
    if len(answer) not in lengths:
        raise ValueError(f"recover(oracle) must return {wanted}, but it returned {len(answer)} bytes.")
    return answer


def _one_value(arguments):
    """The page receives no arguments as [], one as itself and several as a list."""
    value = arguments[0] if len(arguments) == 1 else list(arguments)
    return list(value) if isinstance(value, tuple) else value


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, cast=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        if exercise == "bbs98-collusion":
            self._cast = cast or new_bbs98_cast()
            self._info = bbs98_info(self._cast)
        else:
            self._cast = cast or new_afgh_cast()
            self._info = afgh_info(self._cast)
        self._calls = 0

    def _count(self):
        self._calls += 1
        if self._calls > PUBLIC_LIMIT:
            raise RuntimeError(f"This game allows at most {PUBLIC_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """The proxy's key "rekey", Bob's key "bob_key" and the group order "order", as bytes."""
        self._count()
        value = _one_value(arguments)
        if not (value is None or (isinstance(value, list) and not value)):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        return dict(self._info)

    def finish(self, answer):
        answer = read_answer(answer, self._exercise)
        if self._exercise == "bbs98-collusion":
            result = evaluate_bbs98(answer, self._cast)
            title, detail = explain_bbs98(result, self._cast)
            record = {"exercise": self._exercise, "returned_key": answer.hex(), "in_range": result["in_range"],
                      "opens_private_mail": result["opens_mail"], "matches_public_key": result["matches_public_key"]}
        else:
            result = evaluate_afgh(answer, self._cast)
            title, detail = explain_afgh(result)
            record = {"exercise": self._exercise, "returned_key": answer.hex(), "answer_kind": result["answer_kind"],
                      "usable": result["usable"], "opens_level2_copy": result["opens_level2"],
                      "opens_level1_mail": result["opens_level1"]}
        return Result(result["won"], title, detail, record)


class AfghGame(Game):
    """The AFGH game has one more free method: scale_g2."""

    def scale_g2(self, *arguments):
        """scale_g2(point, scalar): the 96-byte G2 point times the 32-byte scalar, as 96 bytes."""
        self._count()
        value = _one_value(arguments)
        if not isinstance(value, list) or len(value) != 2:
            raise ValueError("Call oracle.scale_g2(point, scalar) with two values: a 96-byte G2 point and a 32-byte scalar.")
        point_bytes, scalar = value
        if not isinstance(point_bytes, bytes) or len(point_bytes) != POINT_BYTES:
            raise ValueError("oracle.scale_g2: the point must be 96 bytes, the compressed encoding of a G2 point.")
        if not isinstance(scalar, bytes) or len(scalar) != SCALAR_BYTES:
            raise ValueError("oracle.scale_g2: the scalar must be 32 bytes, most significant byte first.")
        try:
            point = G2.decode(point_bytes)
        except ValueError:
            point = None
        if point is None or G2.is_infinity(point):
            raise ValueError("oracle.scale_g2: these 96 bytes are not a point of G2 other than the identity.")
        number = int.from_bytes(scalar, "big")
        if not 1 <= number < R:
            raise ValueError("oracle.scale_g2: the scalar must be from 1 to r − 1.")
        return G2.encode(G2.multiply(point, number))


def create_game(exercise, cast=None):
    return AfghGame(exercise, cast) if exercise == "afgh-collusion" else Game(exercise, cast)
