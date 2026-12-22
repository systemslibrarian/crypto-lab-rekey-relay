def recover(oracle) -> bytes:
    """Do the BBS98 pooling under AFGH and return what it gives: the weak key g2^a1."""
    given = oracle.info()
    rk = given["rekey"]                           # g2^(a1 * b2): a point, not a number
    b2 = int.from_bytes(given["bob_key"], "big")  # b2, held by Bob
    r = int.from_bytes(given["order"], "big")

    # b2 / rk means nothing, because rk is a point of G2. Bob can only remove his own part:
    # scaling rk by b2^-1 leaves g2^(a1 * b2 * b2^-1) = g2^a1, the weak key.
    weak_key = oracle.scale_g2(rk, pow(b2, -1, r).to_bytes(32, "big"))

    # a1 itself stays in the exponent. Getting a1 from g2^a1 is a discrete logarithm,
    # so the weak key is the best key the proxy and Bob can return.
    return weak_key
