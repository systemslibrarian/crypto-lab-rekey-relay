"""Points of the BLS12-381 groups G1 and G2, in plain Python, for this classroom game only.

The Rekey Relay game needs three things from the curve, and this file has those three and
nothing more: adding points, multiplying a point by a whole number (a scalar), and the
48-byte (G1) and 96-byte (G2) compressed encodings that the page's @noble/curves library also
uses. There is no pairing. The code is slow and does not run in constant time. Never use it
to protect anything.

tests/test_kit.py checks it against the published compressed test vectors of the
zkcrypto/bls12_381 library: [i]G for i = 0 to 999, in G1 and in G2.
"""

import secrets

# The field prime p and the prime order r of G1 and G2.
P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


class _Fp:
    """Numbers modulo p, stored as Python int."""

    zero, one = 0, 1

    @staticmethod
    def add(a, b):
        return (a + b) % P

    @staticmethod
    def sub(a, b):
        return (a - b) % P

    @staticmethod
    def mul(a, b):
        return a * b % P

    @staticmethod
    def neg(a):
        return -a % P

    @staticmethod
    def inv(a):
        return pow(a, -1, P)

    @staticmethod
    def small(n):
        return n % P

    @staticmethod
    def sqrt(a):
        root = pow(a, (P + 1) // 4, P)  # p = 3 mod 4
        return root if root * root % P == a else None

    @staticmethod
    def sort_bit(y):
        return 2 * y >= P

    @staticmethod
    def to_bytes(a):
        return a.to_bytes(48, "big")

    @staticmethod
    def from_bytes(data):
        value = int.from_bytes(data, "big")
        if value >= P:
            raise ValueError("a coordinate is not below p")
        return value


class _Fp2:
    """Numbers c0 + c1*i with i*i = -1, stored as a pair (c0, c1)."""

    zero, one = (0, 0), (1, 0)

    @staticmethod
    def add(a, b):
        return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)

    @staticmethod
    def sub(a, b):
        return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)

    @staticmethod
    def mul(a, b):
        t0, t1 = a[0] * b[0], a[1] * b[1]
        return ((t0 - t1) % P, ((a[0] + a[1]) * (b[0] + b[1]) - t0 - t1) % P)

    @staticmethod
    def neg(a):
        return (-a[0] % P, -a[1] % P)

    @staticmethod
    def inv(a):
        norm = pow(a[0] * a[0] + a[1] * a[1], -1, P)
        return (a[0] * norm % P, -a[1] * norm % P)

    @staticmethod
    def small(n):
        return (n % P, 0)

    @staticmethod
    def pow(a, e):
        out = _Fp2.one
        while e:
            if e & 1:
                out = _Fp2.mul(out, a)
            a = _Fp2.mul(a, a)
            e >>= 1
        return out

    @staticmethod
    def sqrt(a):
        # Adj and Rodriguez-Henriquez, "Square root computation over even extension fields",
        # algorithm 9 (for p = 3 mod 4). The result is checked, so a wrong branch cannot pass.
        a1 = _Fp2.pow(a, (P - 3) // 4)
        alpha = _Fp2.mul(_Fp2.mul(a1, a1), a)
        x0 = _Fp2.mul(a1, a)
        minus_one = (P - 1, 0)
        if alpha == minus_one:
            root = (-x0[1] % P, x0[0])  # i * x0
        else:
            root = _Fp2.mul(_Fp2.pow(_Fp2.add(_Fp2.one, alpha), (P - 1) // 2), x0)
        return root if _Fp2.mul(root, root) == a else None

    @staticmethod
    def sort_bit(y):
        part = y[1] if y[1] else y[0]
        return 2 * part >= P

    @staticmethod
    def to_bytes(a):
        return a[1].to_bytes(48, "big") + a[0].to_bytes(48, "big")

    @staticmethod
    def from_bytes(data):
        return (_Fp.from_bytes(data[48:]), _Fp.from_bytes(data[:48]))


class Curve:
    """y^2 = x^3 + b over one field. Points are Jacobian triples (X, Y, Z); Z = 0 is infinity."""

    def __init__(self, name, field, b, generator, size):
        self.name, self.F, self.b, self.size = name, field, b, size
        self.infinity = (field.one, field.one, field.zero)
        self.generator = (generator[0], generator[1], field.one)

    def is_infinity(self, point):
        return point[2] == self.F.zero

    def double(self, point):
        F = self.F
        X, Y, Z = point
        if Z == F.zero or Y == F.zero:
            return self.infinity
        a, b = F.mul(X, X), F.mul(Y, Y)
        c = F.mul(b, b)
        d = F.sub(F.mul(F.add(X, b), F.add(X, b)), F.add(a, c))
        d = F.add(d, d)
        e = F.add(F.add(a, a), a)
        x3 = F.sub(F.mul(e, e), F.add(d, d))
        c8 = F.mul(c, F.small(8))
        y3 = F.sub(F.mul(e, F.sub(d, x3)), c8)
        z3 = F.mul(F.add(Y, Y), Z)
        return (x3, y3, z3)

    def add(self, p, q):
        F = self.F
        if self.is_infinity(p):
            return q
        if self.is_infinity(q):
            return p
        X1, Y1, Z1 = p
        X2, Y2, Z2 = q
        z1z1, z2z2 = F.mul(Z1, Z1), F.mul(Z2, Z2)
        u1, u2 = F.mul(X1, z2z2), F.mul(X2, z1z1)
        s1 = F.mul(F.mul(Y1, Z2), z2z2)
        s2 = F.mul(F.mul(Y2, Z1), z1z1)
        h = F.sub(u2, u1)
        r = F.sub(s2, s1)
        if h == F.zero:
            return self.double(p) if r == F.zero else self.infinity
        i = F.mul(F.add(h, h), F.add(h, h))
        j = F.mul(h, i)
        r = F.add(r, r)
        v = F.mul(u1, i)
        x3 = F.sub(F.sub(F.mul(r, r), j), F.add(v, v))
        s1j = F.mul(s1, j)
        y3 = F.sub(F.mul(r, F.sub(v, x3)), F.add(s1j, s1j))
        z3 = F.mul(F.sub(F.mul(F.add(Z1, Z2), F.add(Z1, Z2)), F.add(z1z1, z2z2)), h)
        return (x3, y3, z3)

    def negate(self, point):
        return (point[0], self.F.neg(point[1]), point[2])

    def multiply(self, point, scalar):
        """[scalar]point, for any whole number scalar >= 0 (4-bit windows)."""
        if scalar < 0:
            raise ValueError("the scalar must not be negative")
        table = [self.infinity, point]
        for _ in range(14):
            table.append(self.add(table[-1], point))
        out = self.infinity
        for shift in range((scalar.bit_length() + 3) // 4 * 4 - 4, -4, -4):
            for _ in range(4):
                out = self.double(out)
            digit = (scalar >> shift) & 15
            if digit:
                out = self.add(out, table[digit])
        return out

    def affine(self, point):
        F = self.F
        if self.is_infinity(point):
            return None
        zinv = F.inv(point[2])
        zinv2 = F.mul(zinv, zinv)
        return (F.mul(point[0], zinv2), F.mul(point[1], F.mul(zinv2, zinv)))

    def equal(self, p, q):
        return self.affine(p) == self.affine(q)

    def in_subgroup(self, point):
        return self.is_infinity(self.multiply(point, R))

    def encode(self, point):
        """The compressed encoding: x, with three flag bits in the first byte."""
        xy = self.affine(point)
        if xy is None:
            return bytes([0xC0]) + bytes(self.size - 1)
        data = bytearray(self.F.to_bytes(xy[0]))
        data[0] |= 0x80 | (0x20 if self.F.sort_bit(xy[1]) else 0)
        return bytes(data)

    def decode(self, data):
        """Read a compressed point with the same rules as @noble/curves; ValueError if invalid.

        It returns the point at infinity for the one encoding of infinity. The caller decides
        whether infinity is allowed.
        """
        if not isinstance(data, bytes) or len(data) != self.size:
            raise ValueError(f"a {self.name} point needs exactly {self.size} bytes")
        compressed, infinity, sort = bool(data[0] & 0x80), bool(data[0] & 0x40), bool(data[0] & 0x20)
        if sort and (infinity or not compressed):
            raise ValueError("invalid flag bits")
        if not compressed:
            raise ValueError("only the compressed encoding is used here")
        body = bytes([data[0] & 0x1F]) + data[1:]
        if infinity:
            if any(body):
                raise ValueError("the infinity encoding must be zero after its flags")
            return self.infinity
        F = self.F
        x = F.from_bytes(body)
        y = F.sqrt(F.add(F.mul(F.mul(x, x), x), self.b))
        if y is None:
            raise ValueError(f"x is not the x coordinate of a point on the {self.name} curve")
        if F.sort_bit(y) != sort:
            y = F.neg(y)
        point = (x, y, F.one)
        if not self.in_subgroup(point):
            raise ValueError(f"the point is not in the order-r subgroup {self.name}")
        return point


G1 = Curve(
    "G1",
    _Fp,
    4,
    (
        0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
        0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
    ),
    48,
)

G2 = Curve(
    "G2",
    _Fp2,
    (4, 4),
    (
        (
            0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
            0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E,
        ),
        (
            0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
            0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE,
        ),
    ),
    96,
)


def random_scalar():
    """A uniform scalar from 1 to r - 1."""
    return secrets.randbelow(R - 1) + 1
