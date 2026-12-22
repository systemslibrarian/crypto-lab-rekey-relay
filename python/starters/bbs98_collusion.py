def recover(oracle) -> bytes:
    """Return Alice's private key a as 32 bytes, most significant byte first."""
    given = oracle.info()
    rk = int.from_bytes(given["rekey"], "big")   # the proxy's key: rk = b * a^-1 mod r
    b = int.from_bytes(given["bob_key"], "big")  # Bob's own private key b
    r = int.from_bytes(given["order"], "big")    # the group order r, a prime
    print("rk =", given["rekey"].hex())
    print("b  =", given["bob_key"].hex())
    print("r  =", given["order"].hex())

    # TODO: use rk, b and r to compute Alice's private key a (a whole number from 1 to r - 1).
    a = 0

    return a.to_bytes(32, "big")
