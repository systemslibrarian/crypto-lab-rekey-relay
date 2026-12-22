def recover(oracle) -> bytes:
    """Pool the proxy's key with Bob's key and return Alice's private key a."""
    given = oracle.info()
    rk = int.from_bytes(given["rekey"], "big")   # rk = b * a^-1 mod r, held by the proxy
    b = int.from_bytes(given["bob_key"], "big")  # b, held by Bob
    r = int.from_bytes(given["order"], "big")    # r is public

    # rk is a plain number mod r, and r is prime, so rk has an inverse: rk^-1 = a * b^-1.
    # Multiply that by b and Bob's part cancels: b * rk^-1 = a.
    a = b * pow(rk, -1, r) % r

    return a.to_bytes(32, "big")
