def recover(oracle) -> bytes:
    """Return a key: 32 bytes (a scalar, tried as Alice's a1) or 96 bytes (a G2 point)."""
    given = oracle.info()
    rk = given["rekey"]                           # the proxy's key g2^(a1 * b2): 96 bytes
    b2 = int.from_bytes(given["bob_key"], "big")  # Bob's secret b2
    r = int.from_bytes(given["order"], "big")     # the group order r, a prime
    print("rk is a G2 point of", len(rk), "bytes")
    print("b2 =", given["bob_key"].hex())

    # oracle.scale_g2(point, scalar) returns the point times the scalar, as 96 bytes.
    # The scalar must be 32 bytes, for example n.to_bytes(32, "big"), with 1 <= n < r.

    # TODO: build the best key you can from rk, b2 and r.
    key = bytes(32)

    return key
