# Rekey Relay Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-rekey-relay/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

1. Open `starters/bbs98_collusion.py` and read it. It already reads the values that the proxy
   and Bob hold and turns them into whole numbers.
2. Run it. It returns 0, which is not a private key, so it wins no games yet.

   ```sh
   python3 run_game.py starters/bbs98_collusion.py
   ```

3. Change the program until it wins. Then try the same idea in `starters/afgh_collusion.py`.

On Windows, type `py` instead of `python3`.

## The story

Alice gave the proxy a re-encryption key rk, so that the proxy can change her ciphertexts into
ciphertexts for Bob. Now the proxy and Bob work together. Each holds one value. Your program
plays both of them: it pools the two values and tries to rebuild Alice's secret.

r is the prime order of the groups on the page (a 255-bit number). Every scalar travels as
32 bytes, most significant byte first: `int.from_bytes(data, "big")` reads one, and
`n.to_bytes(32, "big")` writes one.

## The two exercises

| File | `oracle.info()` gives | Your program returns |
| --- | --- | --- |
| `bbs98_collusion.py` | `"rekey"`: rk = b · a⁻¹ mod r (32 bytes), `"bob_key"`: Bob's private key b (32 bytes), `"order"`: r (32 bytes) | Alice's private key a, 32 bytes |
| `afgh_collusion.py` | `"rekey"`: rk = g2^(a1 · b2), a point of the group G2 (96 bytes), `"bob_key"`: Bob's secret b2 (32 bytes), `"order"`: r (32 bytes) | a key: 32 bytes (a scalar) or 96 bytes (a G2 point) |

**bbs98-collusion.** BBS98 has one private key per person. After your program returns, Alice
receives new private mail. You win the game when your 32 bytes, used as Alice's private key,
open that mail, and the value is from 1 to r − 1.

**afgh-collusion.** AFGH gives Alice two secrets, a1 and a2. The game makes two new
ciphertexts for Alice after your program returns: a level-2 copy, the kind that the proxy can
change for Bob, and level-1 private mail, which the proxy never touches. A 32-byte answer is
tried as Alice's master secret a1 on both. A 96-byte answer must be a point of G2, and it is
tried as a "weak key" on the level-2 copy. You win only when your key opens the level-1
private mail. Predict first: can the proxy and Bob do that here?

In this exercise the oracle has a second free method, because Python has no curve arithmetic:
`oracle.scale_g2(point, scalar)` returns the 96-byte G2 point multiplied by the 32-byte scalar.
The point must be a valid G2 point other than the identity, and the scalar must be from 1 to
r − 1.

## Rules

- `oracle.info()` takes no arguments. `oracle.info()` and `oracle.scale_g2()` are free, and
  together you may call them at most 16 times in one game.
- Return `bytes` of the right length. A wrong type, a wrong length, a wrong call or call
  number 17 ends the game as an error, even when your program catches the error. An error is
  never counted as a win.
- Every game draws new keys for Alice and Bob and new mail, so a key from one game is
  worthless in the next.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The game keeps its secret values in the runner and
exposes the oracle methods through the game interface. That process boundary is a classroom control.
The selected file still runs with your local account’s permissions, including access to files and
the network available to that account. Run only your own or trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends the
whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the game, its rules and the checks. Read its first comment to see how the kit
  decides which key opens which ciphertext.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the BLS12-381 point arithmetic and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The code here is for teaching only. It is slow and not safe for real use. Do not use it to protect anything.
