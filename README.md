# Rekey Relay

A browser demo of **proxy re-encryption**. In the ordinary relay exercise, the relay receives a delegation key and ciphertext, and transforms the ciphertext for a new recipient. Compare which fields change and how the security assumptions differ across the two schemes.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-rekey-relay/

---

## What It Is

Two proxy re-encryption constructions adapted to run on the same curve. Both use the exhibit’s HKDF-SHA-256 and AES-256-GCM wrapper to handle student-entered text.

The last tab is a **Challenge**: you write the proxy-and-Bob collusion yourself in Python and measure it. Under BBS98 your program recovers Alice’s private key; under AFGH the same pooling gives only the weak key, which opens her level-2 copy and not her level-1 mail.

**BBS98** — Matt Blaze, Gerrit Bleumer and Martin Strauss, *"Divertible Protocols and Atomic Proxy Cryptography"*, EUROCRYPT 1998. The first proxy re-encryption scheme. It is ElGamal with the roles of the two ciphertext components swapped, so that the recipient's key sits alone in one of them and the message-blinding factor in the other:

```
keygen        sk = a,  pk = [a]g
encrypt to A  c1 = M + [k]g          the message half, recipient-independent
              c2 = [k]pk_A = [ka]g   the key half
rekeygen      rk = b · a⁻¹ mod r
re-encrypt    c2' = [rk]c2 = [kb]g,  c1 untouched
decrypt by B  [k]g = [b⁻¹]c2',  M = c1 − [k]g
```

This exhibit expresses the relay equations in BLS12-381’s **G1**, using point addition and scalar multiplication. [BBS98 §3.1](https://dud.inf.tu-dresden.de/sirene/people/gerrit/papers/divertproxy.pdf) uses multiplication and exponentiation modulo a prime and encrypts a group message directly. The re-encryption key here is a scalar modulo the 255-bit subgroup order. Its 32-byte representation uses padding when needed. See the [CFRG pairing-friendly-curves draft §§4.2.1 and 5.2](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-pairing-friendly-curves-16#section-5.2) for the curve parameters and scalar encoding. The exhibit’s ElGamal layer relies on DDH hardness in G1. BLS12-381’s Type-3 pairing takes inputs from different groups and has no efficient map from G1 to G2. SXDH is the assumption that DDH is hard in both source groups.

**AFGH** — Giuseppe Ateniese, Kevin Fu, Matthew Green and Susan Hohenberger, *"Improved Proxy Re-encryption Schemes with Applications to Secure Distributed Storage"*, NDSS 2005; extended version ePrint 2005/028; ACM TISSEC 9(1), 2006. Specifically their **§3.1 "A Third Attempt"** — the two-component-key scheme they implemented and benchmarked, and the one people mean by "AFGH". It is *not* the Second Attempt (`pk = g^a`, `rk = g^{b/a}`), which rests on a non-standard assumption the authors give as their reason for moving on, and which leaks a different weak key.

```
keygen        sk = (a1, a2),  pk = (Z^a1 in GT,  [a2]g2 in G2)
E2 to A       alpha = [k]g1                    in G1, re-encryptable
              beta  = M · Z^(a1·k)             in GT
D2 by A       M = beta / e(alpha, g2)^a1       exponent a1, NOT 1/a1
E1 to A       alpha = Z^(a_i·k),  beta = M · Z^k,  i in {1,2}, terminal
D1 by A       M = beta / alpha^(a_i⁻¹)
rekeygen      rk = [a1]·([b2]g2) = [a1·b2]g2   in G2, non-interactive
re-encrypt    alpha' = e(alpha, rk) = Z^(a1·b2·k),  beta unchanged
```

AFGH is written for a *symmetric* pairing `e: G × G → GT`. BLS12-381 is Type-3, so the two source-group roles have to be split across G1 and G2. `ReEncrypt` pairs the first component of each level-2 ciphertext with the re-encryption key, so these roles must use opposite source groups. This exhibit chooses the 48-byte compressed G1 encoding for the per-ciphertext component and 96-byte compressed G2 for the delegation key. The mirror assignment is algebraically valid, adds 48 bytes to each level-2 ciphertext, and saves 48 bytes on each delegation key. The transformed key component stays in GT in either assignment. The relay operation only accepts level-2 inputs. The public key's first component must live in **GT** — publishing `[a1]g2` would publish the collusion weak key itself, and anyone holding the public key could then decrypt every level-2 ciphertext. `a1` and `a2` are therefore sampled independently, and `test/hardening.test.ts` proves what happens when they are not.

**Security model, stated at the level each paper actually reaches.** [AFGH Theorem 3.1](https://web.eecs.umich.edu/~kevinfu/papers/ateniese_proxy-reenc-ndss05.pdf) prove semantic security under eDBDH and master-secret security under discrete-log hardness for the original symmetric-pairing scheme. The exhibit gives no reduction for its Type-3 adaptation or message wrapper. BBS98 does not carry a comparable proof: it introduces atomic proxy cryptography and argues its ElGamal-based construction informally, resting on the discrete-log setting ElGamal is built in. Saying "both papers prove semantic security" would flatter the older one. **Neither claims CCA2 security**, and AFGH state explicitly that their guarantees apply only to "ciphertexts that were honestly generated by the sender; no guarantee is implied in the case of malformed ciphertexts." The `MALFORMED_RK`, `RK_MISMATCH` and degenerate-component refusals this demo surfaces are therefore implementation hygiene, outside both papers' models — worth having, not scheme properties.

**Not production cryptography.** This is a teaching demo. Keys live in memory for one session and are discarded on reload; there is no key management, no proof of possession at key registration, and no CCA2 security. Do not use this code to protect anything.

---

## Exhibits

1. **The Relay** — Alice encrypts to herself, issues a re-encryption key, the proxy transforms, Bob decrypts. Four buttons, four real operations on real BLS12-381 group elements, with an **exponent ledger** filling in beside them that shows the `a` and the `a⁻¹` annihilating and the `b` landing where `a` was. The message-carrying half of the ciphertext is printed before and after the hop and compared byte for byte. Three break-it controls reach `MALFORMED_RK`, `RK_MISMATCH`, and Alice’s key being refused for Bob’s transformed copy. Try the malformed key before and after step 3. The refusal tells you whether the proxy already holds the valid key. A zero scalar or an identity-point key would collapse the transformed key half to the group identity. Other ciphertext fields could still differ. A separately retained original still decrypts with Alice’s key.

2. **Collusion** — the proxy contributes `rk`, the delegatee contributes his own key, and under BBS98 one division puts Alice's private key on the table. The recovered scalar is checked two independent ways: against Alice's actual key, and by recomputing `[recovered]g` and comparing it against the public key she published, which the collusion never touched. Then the recovered key opens a message written *after* the collusion. Switch to AFGH and the same attack has no analogue — but the panel does not stop there. It shows what the colluders *do* get, uses it, and then shows what it cannot open.

3. **One Hop** — the same ciphertext relayed down Alice → Bob → Carol → Dave. Under AFGH it stops after one hop with `ALREADY_REENCRYPTED`, because this ReEncrypt operation requires the key half in G1 and its output has the key half in GT. The transformed exponents still depend on the encryption randomness. Under BBS98 the three hops succeed in the same ciphertext format. The exhibit records the hop counts, and the verdict requires the final holder’s readback to match the original. The proxy can *multiply two re-encryption keys together* to mint a delegation nobody issued. `WRONG_LEVEL` is reachable in both directions.

4. **Delegation Graph** — which delegation endpoints the relay records. Install edges by hand and watch the graph accumulate; under BBS98 a transitive-closure table shows the delegations the proxy can perform that nobody authorised. A second control shows why the unchanged message-carrying ciphertext field can link records when an observer sees both sides of the relay. The match alone neither identifies the actors nor establishes plaintext secrecy.

5. **Un-delegate** — the negative claim, run rather than stated. Delegate, relay, collude once, revoke, and then read a message written after the revocation. The rotation check generates a new key pair, encrypts one new message and checks that the old capability cannot open that ciphertext. Existing ciphertexts are outside this check. The verdict reports relay removal and retained readback separately. A missing or mismatched readback is inconclusive about revocation.

6. **Vectors** — three tables, kept separate on purpose. Eight published specification vectors recomputed in your browser through the same @noble/curves arithmetic and direct WebCrypto primitives the demo uses, not through the relay wrapper; two self-checks (pairing bilinearity and the exact order of the pairing generator Z, which requires both Z ≠ 1 and Z^r = 1 for prime r); and nine scheme transcription checks that run through `bbs98.ts` and `afgh.ts` rather than re-deriving the equations beside them. Green because a comparison came out equal just now, not because a badge was pasted in. The unit suite adds five more published vectors that need no interactive surface.

7. **Challenge** — the collusion written by you, in Python, inside the page, and measured over fresh games. See *Challenge: pool the proxy’s key with Bob’s key* below.

In the exhibit tabs, use Left or Right Arrow to move focus and Enter or Space to open the focused exhibit. Tab moves from the tab list into the open panel. The scheme selector applies to the relay exhibits. Vectors checks both schemes, and Challenge has its own exercise selector.

The Relay result compares the before-and-after bytes of the unchanged ciphertext component, AES-GCM nonce, ciphertext and tag. The recipient recovers the secret group element M with its private key and supplies the encoding of M to HKDF. An ordinary round trip tests correctness for the displayed inputs. The plaintext readback preserves line breaks and spaces so you can compare it with what Alice entered. After Bob reads the message, open **Compare the UTF-8 bytes** to inspect the exact byte sequences the result compared.

A **persistent proxy panel** sits below the tabs and never unmounts. It logs encoded fields from the local relay, including its outputs. The byte count sums the recorded fields, counting repeated bytes separately. New keys clear the journal and stored delegations. Its byte search follows the current Relay input and checks each recorded field, including bytes beyond the journal's abbreviated display. An empty message skips the search, and a new journal shows a pending search until the proxy has recorded bytes. Editing the message preserves the journal. The Relay status distinguishes a draft before encryption, a pending encryption whose result will be discarded, and a previously displayed ciphertext that has been retired. Unrelated binary fields can match by chance, especially for short messages. A zero count for the current input and journal cannot establish secrecy.

---

## Challenge: pool the proxy’s key with Bob’s key

The Challenge tab (also opened by the link under the title, or by `#challenge` in the address) runs your Python program against fresh games. Your program plays the proxy and Bob working together. Every game makes new keys for Alice and Bob with the lab’s own `keygen`, and after your program returns it encrypts new mail to Alice with the lab’s own encrypt functions. Answers are judged with the lab’s real decrypt functions. The entry point is `def recover(oracle) -> bytes:`.

| Exercise | `oracle.info()` gives | Your program returns | You win when |
| --- | --- | --- | --- |
| `bbs98-collusion` | `rekey`: rk = b · a⁻¹ mod r, `bob_key`: b, `order`: r (32 bytes each, most significant byte first) | Alice’s private key a, 32 bytes | the value is from 1 to r − 1 and, used with `bbs98.decrypt`, it opens the mail Alice received after your program returned |
| `afgh-collusion` | `rekey`: rk = g2^(a1 · b2), a 96-byte compressed G2 point, `bob_key`: b2, `order`: r | 32 bytes (a scalar, tried as a1) or 96 bytes (a G2 point, tried as the weak key) | your key opens Alice’s **level-1** private mail (`afgh.attemptLevel1WithScalar`); each result also says whether it opened her level-2 copy (`afgh.decryptWithWeakKey` or `afgh.decrypt`) |

In the AFGH game the oracle has a second free method, `oracle.scale_g2(point, scalar)`, which multiplies a G2 point by a scalar from 1 to r − 1 with the lab’s own arithmetic, because Python has no curve arithmetic. `info()` and `scale_g2()` together may be called at most 16 times per game. A wrong type, a wrong length, a wrong call or call number 17 ends the run as an error, never as a win.

Predicted results, from the algebra rather than from runs: the BBS98 worked program (`a = b · rk⁻¹ mod r`) wins 100% of games; the BBS98 starter (it returns 0) and the control that multiplies instead of dividing (b · rk = b² ÷ a) win 0%. The AFGH exercise measures the improved scheme: the worked program strips Bob’s part (rk scaled by b2⁻¹ = g2^a1) and wins **0%**, and every game says “Only the level-2 copy opened”; its control (rk scaled by b2) says “Neither copy opened”. Opening the level-1 mail needs the number a1, and getting a1 from g2^a1 is a discrete logarithm.

**Python kit.** Run only your own or trusted Python files. The native kit runs them with your local account’s permissions. The page offers `rekey-relay-python-kit.zip`, built from `python/`: the same two games in plain Python (`oracle.py`, with BLS12-381 G1 and G2 point arithmetic in `labkit/bls12_381.py`, checked against the published zkcrypto/bls12_381 compressed vectors), the starters, the worked solutions, `run_game.py` and the kit’s own tests. BBS98 in the kit is real group-level ElGamal in G1. The kit has no pairing, so for AFGH it decides with the equivalent group facts that `oracle.py` states at its top. `python/fixtures/rekey-collusion.json` holds values computed with py_ecc 8.0.0 (`scripts/rekey-collusion-fixture.py`), which the TypeScript test and the kit test both reproduce.

---

## When to Use It

**Use proxy re-encryption when** you have data encrypted at rest under one key, a storage service you do not want to trust with plaintext, and a need to grant read access to new parties over time — encrypted mail forwarding, encrypted file sharing, and distributed storage are the applications AFGH themselves name.

**Compare AFGH’s delegation and security model with BBS98’s.** AFGH lets the delegator use the recipient’s public key to issue a one-way delegation. BBS98 requires both private keys to generate the forward delegation scalar. The reverse direction uses its modular inverse. The construction can expose the delegator’s private key if the proxy and recipient collude. Its authors describe it as a “symmetric proxy function” requiring bilateral trust. The classroom exercise illustrates these properties.

**Do NOT use either of these** where you need to withdraw an already-issued delegation. Neither construction on this page can. See *What Can Go Wrong*.

**Do NOT use either** where the delegation graph itself is sensitive and the proxy is not trusted with it. The re-encryption key *is* the relationship; the proxy must hold it to do anything.

**Do NOT use BBS98 at all** in a new design. It is here because it is the origin of the idea and because its flaw is the clearest thing in the field.

---

## Live Demo

https://systemslibrarian.github.io/crypto-lab-rekey-relay/

Type a message, press the four relay buttons in order, and watch the exponent ledger. Starting encryption again clears the previous result immediately. Issuing the delegation again returns the exercise to the point before the hop, so Bob must wait for the relay to transform the ciphertext again. Then open **Collusion**, press *Run the collusion*, and compare the recovered scalar with Alice's key. Flip the scheme switch at the top and do it again. Everything is computed in your browser; nothing is sent anywhere and nothing is stored except the string `dark` under the `theme` key.

---

## What Can Go Wrong

**Collusion, under BBS98 — total.** `rk = b·a⁻¹` is a scalar and the group order is public, so the delegatee divides his own key into it and gets `a`. Not a weakness in an assumption, not a cryptanalytic attack — one modular division. AFGH put it plainly: *"if the proxy and Bob collude, they can recover her secret key as (a/b)·b = a!"* BBS98's own deployment model makes it worse, because that paper intends proxy keys to be **published** — under Blaze, Bleumer and Strauss's model Bob needs no collusion at all, only the public key and his own.

*(On which way round `rk` points: this lab builds it as `b·a⁻¹`, following the EUROCRYPT paper — "the proxy key π_{A→B} is a⁻¹b and the proxy function is simply c2^π". AFGH's related-work paragraph, quoted above, writes the same fact loosely as the reciprocal. Both orientations appear in the literature and only one works for encryption; the reciprocal is the correct one for the identification and signature cryptosystems in that same EUROCRYPT paper, where the delegatee's secret must be required rather than removed. The Vectors tab pins the encryption orientation with small scalars.)*

**Collusion, under AFGH — bounded, not eliminated.** The colluders compute `rk^(1/b2) = [a1]g2`, the paper's *weak* secret. It opens every level-2 ciphertext under Alice's key, forever, offline, with no proxy involved, and it is a 96-byte value they can hand to anyone. What it does **not** give them is the scalar `a1` (that is a discrete logarithm in G2), any level-1 ciphertext addressed to Alice, or the ability to forge a fresh re-encryption key to a third party (that is CDH). AFGH's comparison table scores collusion-safety "Yes\*", footnoted *"indicates master secret key only"* — this demo does not round that up. The practical significance of master-secret security: if Alice uses the same key pair for Schnorr or ElGamal signatures, which are proofs of knowledge of the discrete log, she can delegate decryption without delegating signing. Under BBS98 she loses both at once.

**No revocation of an issued capability, in either construction here.** A cooperating proxy can stop using a deleted delegation key. A copy already held outside that proxy can still apply to eligible ciphertexts under the old key. Rotating Alice’s key changes the key for future ciphertexts. Moving stored data to the new key requires a separate re-encryption step, and previously copied ciphertexts remain subject to their old delegation.

*Scope that claim carefully.* It is about the two constructions on this page, not about proxy re-encryption as a field, and it is refutable if stated flatly:

- **Cryptographic, forward-only.** AFGH's own §3.2 temporary unidirectional scheme ([ePrint 2005/028](https://eprint.iacr.org/2005/028), "Temporary Unidirectional Proxy Re-encryption"). A trusted server broadcasts a fresh random `h_i` each period and every `rk` is pinned to it, so advancing the period invalidates all outstanding delegations at once — *"a single global change can invalidate all previous delegations without any user needing to change their public key."* The costs are a trusted beacon, an interactive rekeygen, and the fact that a stale key still re-encrypts anything encrypted **during** its period. Also Liu, Wang and Wu, *"Time-based proxy re-encryption scheme for secure data sharing in a cloud environment"*, Information Sciences 258:355–370, 2014.
- **Scope narrowing, frequently miscited as revocation.** Weng, Deng, Ding, Chu and Lai, *"Conditional proxy re-encryption secure against chosen-ciphertext attack"*, ASIACCS 2009; Tang, *"Type-Based Proxy Re-encryption and Its Construction"*, INDOCRYPT 2008; Liang, Cao, Lin and Shao, *"Attribute based proxy re-encryption with delegating capabilities"*, ASIACCS 2009. These bind a delegation to a keyword, a type or an attribute policy. None of them revokes anything: once the condition is fixed and the key is out, the proxy re-encrypts every matching ciphertext forever.
- **The underlying limit.** A re-encryption key is a capability over a ciphertext *set*, not over a session. Revocation can shrink which future ciphertexts join that set; it cannot claw back one already in it. Schemes that update `rk` on revocation must also update the stored ciphertexts, which is "rotate and re-encrypt" relocated to the server — effective only if the server actually runs the pass and discards what came before.

**Neither classroom construction is non-transferable.** AFGH’s 2005 comparison reports this property missing from every scheme in that table, including theirs. The later construction by Guo and colleagues uses a security model that exposes one matching pair of a delegatee secret key and a re-encryption key. [Journal abstract](https://doi.org/10.1093/comjnl/bxy096).

**Metadata.** This proxy is given the endpoints of installed delegations. The unchanged message-carrying ciphertext field can also link records for someone who observes both sides of a transform. Duplicate values make matching ambiguous and identities require additional evidence. For many deployments that graph is the sensitive part.

**Transitivity, under BBS98.** `rk(A→B) · rk(B→C) = rk(A→C)`. The proxy composes delegations on its own. The original paper says so: *"The proxy relationship is necessarily transitive."*

**Original access.** After transformation, the check tries Alice's key against Bob's transformed copy. Alice can still decrypt a separately retained original. [AFGH, §2 and Table 1](https://www.ndss-symposium.org/wp-content/uploads/2017/09/Improved-Proxy-Re-Encryption-Schemes-with-Applications-to-Secure-Distributed-Storage-Kevin-Fu.pdf) describe original access as the ability to open the transformed copy. The paper explains how an extra ciphertext term can provide it in BBS and their pairing schemes, at a possible cost to proxy invisibility. This exhibit uses the base transformations.

**Rogue key registration.** Neither scheme requires a proof of possession. If Mallory registers Carol's published `[b2]g2` as his own, `rk(A→Mallory)` is bit-identical to `rk(A→Carol)` — and *Carol*, not Mallory, is the one who can open the result. Key registration is out of scope for both papers' models; a deployment needs a proof of possession at registration.

**Self-delegation.** `rk(A→A) = [a1·a2]g2`, and Alice knows `a2`, so anyone holding both recovers her own weak key `[a1]g2` — the full collusion residue with only one party involved.

**Subgroup safety.** BLS12-381 is *not* subgroup-secure: the cofactors of all three groups contain prime factors smaller than `r`. `@noble/curves` validates curve and order-r subgroup membership in `G1.Point.fromBytes` and `G2.Point.fromBytes`, but `Fp12.fromBytes` validates neither. Every place this lab raises a *received* value to a secret exponent — a delegatee opening a level-1 ciphertext the proxy handed him — checks `x^r == 1` first. That test is complete rather than heuristic, because `Fp12*` is cyclic.

**Serialization is not interoperable.** The data-encryption key is derived from `@noble/curves`' Fp12 byte order. There is no standardized compressed encoding for GT and libraries differ in their Fp12 tower construction, so another implementation of this scheme would derive a different key from the same group element. That is a property of this demo, not of the scheme.

---

## Real-World Usage

[AFGH’s encrypted storage prototype](https://www.ndss-symposium.org/ndss2005/improved-proxy-re-encryption-schemes-applications-secure-distributed-storage/)
used Chefs, a read-only networked file system. The block store served encrypted file data.
A separate access-control server re-encrypted a lockbox containing the AES content key
for each authorized reader. The reader opened that lockbox and used the key to decrypt
the file data. The idea also applies to encrypted-email forwarding, scoped key escrow
and other systems that delegate access to encrypted data.

The constructions in this exhibit illustrate different delegation rules. In BBS98 the
proxy can apply successive delegations to a ciphertext. The AFGH construction shown
here produces a terminal ciphertext after one hop. Key rotation, access revocation and
the privacy of the delegation graph each require their own analysis.

The pairing library here, `@noble/curves`, is the same implementation used in production Ethereum and post-quantum tooling. Its latest independent audit is "at version 2.3.0, in Aug 2026, by [Trail of Bits]" with scope "everything"; this lab pins `^2.4.0`, one release past that, so the version shipped here is not itself covered. The BLS12-381 curve is the one used for Ethereum's consensus signatures, Zcash's Sapling circuits, and drand's randomness beacon.

---

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-rekey-relay.git
cd crypto-lab-rekey-relay
npm install
npm run dev        # http://localhost:5173/crypto-lab-rekey-relay/
```

```bash
npm test           # the Python kit's tests, then the unit and correctness suite
npm run build      # tsc --noEmit && vite build
npm run test:a11y  # the axe WCAG 2.1 A/AA gate, against the production build
npm run test:e2e   # the claims and Challenge suites
```

The Playwright suites build the site and serve it on port 4699 before running, so what they test is what ships. First run needs `npx playwright install chromium`.

---
## Build & Verify

**241 tests, all passing**, and none of them skipped: 156 unit tests, 19 Python kit tests, 52 claims tests and 14 Challenge browser tests. Three accessibility walks run on top of them: desktop, 380px and 280px.

**156 unit tests** (`npm test`, Vitest):

| file | what it holds |
|---|---|
| `test/kat.test.ts` | **13 specification known-answer vectors** plus one negative binding test. BLS12-381 field modulus, subgroup order, both generators' affine coordinates and compressed encodings against draft-irtf-cfrg-pairing-friendly-curves-11 §4.2.1; HKDF-SHA-256 Test Cases 1–3 from RFC 5869 Appendix A; AES-256-GCM Test Cases 13–16 from the Galois/Counter Mode specification. The HKDF and GCM vectors use the same direct WebCrypto primitives as `kem.ts`; separate wrapper-level round trips cover the fixed published extract salt, scheme-specific expand info, generated IV, application AAD and authenticated opening. |
| `test/vectors.test.ts` | 16 scheme transcription fixtures. They use small hand-checkable scalars derived independently of `src/` and re-derived a second way in the test. Saving an implementation's own output can catch later changes and can preserve an existing mistake. These fixtures check BBS98's `b·a⁻¹` (the reciprocal belongs to the *signature* cryptosystem in the same paper) and AFGH's level-2 exponent `a1` (the `1/a` form belongs to the Second Attempt). |
| `test/bbs98.test.ts` | 21 tests. Round trips, the exponent ledger recomputed independently of `reencrypt`, the byte-identical message half, the collusion checked against both the scalar and the published public key, bidirectionality, transitivity, unbounded multi-hop, and every fail-closed edge. |
| `test/afgh.test.ts` | 27 tests. Both encryption levels, both decryption levels, native level-1 decryption under either component, the re-encryption landing exactly on `Z^(a1·b2·k)`, unidirectionality, the weak key and what it does and does not open, original access, and all four failure codes. |
| `test/hardening.test.ts` | 23 tests for the properties the page claims out loud: `a1 ≠ a2` (with the total break shown when they are equal), GT subgroup membership, `rk` verifiability in BBS98 and its absence in AFGH, self-delegation, rogue-key registration, the public linkability of a re-encryption, and six degenerate-component cases — including one driven through the Proxy itself rather than the scheme, because the journal is written before validation and had to be made able to serialize the malformed inputs it exists to record. |
| `test/proxy.test.ts` | 12 tests. The plaintext-exposure search over everything the proxy handled, with a positive control so the search cannot be vacuous; the delegation graph; revocation and what it fails to revoke. |
| `test/kem.test.ts` | 9 tests. Domain separation, AAD binding, nonce freshness, tag length, and authenticated-failure behaviour. |
| `test/group.test.ts` | 18 tests. Rejection sampling, modular inversion, serialization round trips, pairing bilinearity, non-degeneracy and the distinction between subgroup membership and exact order. |
| `test/rekey-collusion.test.ts` | 10 tests for the Challenge game: what `info()` discloses, the py_ecc fixture and the published generator encodings, the BBS98 division winning fresh games and the product losing, the AFGH weak key opening only the level-2 copy, new keys and new mail per game, each win condition on its own, every explanation, every refusal and limit, and the record. |
| `test/revocation-evidence.test.ts`, `test/noble-audit.test.ts`, `test/lab-refresh.test.ts` | 3, 2 and 1 tests: the revocation verdict reports relay refusal and retained readback separately, the pinned @noble version is stated against its latest audit, and an interrupted key refresh leaves the previous keys intact. |

**19 Python kit tests** (`npm run test:python`, also the first half of `npm test`): the published curve vectors and the py_ecc fixture, what `info()` discloses, `scale_g2`, each win condition, the titles, every refusal and limit, the solutions, starters and controls, and `run_game.py` as a command.

**14 Challenge browser tests** (`e2e/challenge.spec.ts`, run by `npm run test:e2e` together with the claims): the panel’s layout and place as the last tab, the old link names, the BBS98 solution, starter and control measured in the page, the AFGH exercise losing with the right result, misuse, timeouts, a Python load failure, shared links, a program surviving a scheme switch, and axe at three widths. `npm run test:challenge-mutations` applies 43 deliberate mistakes to the game file and requires the named unit test to fail for each.

**52 claims tests** (`npm run test:e2e`, Playwright; `e2e/claims.spec.ts` and the four `e2e/*.claims.spec.ts` files) — does the page tell the truth? Most of them compare two values the page printed, or re-derive a claim by a different route than the source takes. The BBS98 collusion is re-derived with a **hand-rolled extended-Euclid inverse** rather than the library the page uses; the AFGH weak key is checked two ways from the page's own printed `rk` and `b2` — once by scaling the point, and once through the pairing identity `e(g1, rk) = e(g1, weak)^b2`, which shares no expression with the source at all, with a negative control so it cannot pass trivially; the plaintext-exposure claim is re-derived by hex-searching everything the page rendered, with a positive control. Every failure code is driven, checked for naming its actual cause, cross-checked against the exported `FAILURE_CODES` enumeration and against the proxy's own journal entry for the same event; one test asserts the set of codes reachable from the page is exactly the set the source declares, so a code cannot be declared and unreachable or shown and undeclared. Retirement and no-op guards are covered both ways.

**The accessibility gate** (`npm run test:a11y`) scans the production build across every driven state — both schemes end to end, all six exhibits, the Challenge tab with a finished and a stopped run, all five failure codes, the retirement and reset states, a full key regeneration, three hover states and three focus rings — at desktop width, at 380px and at 280px. Every `<details>` on the page is opened through its own summary, and the drive counts them against the number the page ships, so adding a disclosure without adding a scan fails the gate. Zero axe violations, zero unexplained `incomplete` results, plus four oracles axe does not have: arithmetic composite-aware contrast, non-text contrast (WCAG 1.4.11), reflow (1.4.10), and keyboard reachability of every scroll region. `e2e/nontext-baseline.ts` is **empty**, which is the terminal state of the ratchet: six real defects were fixed rather than listed.

**Mutation-checked, including one mutation that the suite did NOT catch.** A green suite is not evidence until you have watched it fail. Eight mutations were applied to the *source*, each confirmed to still build and to change the bundle hash: BBS98's rekey orientation inverted (caught by the pinned vector), AFGH's level-2 exponent flipped to `1/a1` (caught by the transcription test), the collusion multiplying instead of dividing (caught by the claims suite's independent re-derivation), the page printing an `rk` it did not use (caught by extended Euclid specifically), the byte-comparison label hard-coded (caught by the claims suite), `--text-dim` degraded (caught by axe and the arithmetic walk), and `--border-strong` degraded (caught by the non-text oracle, in a strict run — the failure mode that had thirteen repos in this fleet certifying themselves clean on an oracle that never executed).

Removing the AES-GCM **additional authenticated data** binding leaves the current scheme tests green. The recipient uses both ciphertext components and its private key to recover M. Changing just the public component used as AAD also changes that recovered M, and the existing payload fails authentication under the resulting key. HKDF takes the encoding of M as input. The separate AAD binding adds defense in depth to this wrapper.

---

## Performance

Measured in Chromium on a 2023 Apple laptop, averaged over repeated runs after warm-up, through the same code path the page uses.

| operation | cost | why |
|---|---|---|
| BBS98 re-encrypt | ~1 ms | one G1 scalar multiplication, and nothing else |
| BBS98 decrypt | ~2 ms | one G1 multiplication, one subtraction, HKDF + AES-GCM |
| BBS98 encrypt | ~4 ms | three G1 multiplications plus the hybrid layer |
| AFGH keygen | ~7 ms | one G2 scalar multiplication and one GT exponentiation |
| AFGH re-encrypt | ~7 ms | exactly one pairing |
| AFGH level-2 encrypt | ~12 ms | one G1 multiply plus two GT exponentiations |
| AFGH level-2 decrypt | ~12 ms | one pairing plus one GT exponentiation |
| AFGH level-1 decrypt | ~12 ms | one GT exponentiation; no pairing |
| one BLS12-381 pairing | ~7 ms | reference timing for operations that call the pairing |

BBS98 is roughly three to ten times faster than AFGH per operation, and gives up the delegator's private key to a single collusion. That is the trade in one line.

Ciphertext sizes follow the same shape. A BBS98 ciphertext is 96 bytes of group elements (two compressed G1 points); an AFGH level-2 ciphertext is 624 (one G1 point plus one GT element); an AFGH level-1 ciphertext is 1152 (two GT elements). GT elements are large because Fp12 has no standardized compressed form. The AES-GCM payload adds a 12-byte nonce, ciphertext the same length as the UTF-8 plaintext, and a 16-byte authentication tag.

---

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. This lab computes pairings on BLS12-381, so that group includes it. The statement does not name BLS12-381, and it publishes no attack, cost, or security level. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Atomic proxy cryptography.** Matt Blaze, Gerrit Bleumer, Martin Strauss. Divertible protocols and atomic proxy cryptography. Lecture Notes in Computer Science, 1998, pp. 127-144. [doi:10.1007/BFb0054122](https://doi.org/10.1007/BFb0054122). Original construction reference for the first delegation example.
- **Proxy re-encryption journal edition.** Giuseppe Ateniese, Kevin Fu, Matthew Green, Susan Hohenberger. Improved proxy re-encryption schemes with applications to secure distributed storage. ACM Transactions on Information and System Security, 2006, pp. 1-30. [doi:10.1145/1127345.1127346](https://doi.org/10.1145/1127345.1127346). The 2006 journal publication of the construction used by the second relay example.
- **Collusion and non-transferability.** Hui Guo, Zhenfeng Zhang, Jing Xu, Ningyu An. Non-transferable Proxy Re-encryption. The Computer Journal, vol. 62, no. 4, April 2019, pp. 490-506. Published online 29 October 2018. [doi:10.1093/comjnl/bxy096](https://doi.org/10.1093/comjnl/bxy096). Defines non-transferability as requiring Bob to give up his own secret key to pass on Alice’s decryption right, even if he cooperates with the proxy. The two classroom constructions lack that property. AFGH’s 2005 comparison found it absent from every scheme in its table. Guo and colleagues later give a construction for a security model that exposes one matching pair of a delegatee secret key and a re-encryption key.
- **Re-encryption keys that reveal the delegation graph.** Giuseppe Ateniese, Karyn Benson, Susan Hohenberger. Key-Private Proxy Re-encryption. Topics in Cryptology – CT-RSA 2009, Lecture Notes in Computer Science, 2009, pp. 279-294. [doi:10.1007/978-3-642-00862-7_19](https://doi.org/10.1007/978-3-642-00862-7_19). Shows that in earlier proxy re-encryption schemes the proxy can tell from a re-encryption key which two participants it connects, and defines key-private re-encryption keys that hide them. Read it with the Delegation Graph exhibit, which hands the relay those endpoints directly.
- **Chosen-ciphertext security for proxy re-encryption.** Ran Canetti, Susan Hohenberger. Chosen-ciphertext secure proxy re-encryption. Proceedings of the 14th ACM Conference on Computer and Communications Security (CCS), 2007, pp. 185-194. [doi:10.1145/1315245.1315269](https://doi.org/10.1145/1315245.1315269). Observes that earlier proxy re-encryption schemes achieved only semantic security while applications often need security against chosen-ciphertext attacks, and gives a definition and a scheme under the Decisional Bilinear Diffie-Hellman assumption. It is the guarantee this page says neither BBS98 nor AFGH claims, and that the MALFORMED_RK and RK_MISMATCH refusals do not supply.
- **Full subgroup membership checks.** Tadanori Teruya. A Note on Subgroup Security in Pairing-Based Cryptography. Proceedings of the 5th ACM ASIA Public-Key Cryptography Workshop (APKC), 2018, pp. 35-43. [doi:10.1145/3197507.3197514](https://doi.org/10.1145/3197507.3197514). Gives a concrete example of insecurity when the full subgroup membership check is replaced by a cheaper one, and recommends the full check. Because BLS12-381 is not subgroup-secure, this lab runs the full check, x^r = 1, on a received GT value before raising it to a secret exponent.
- **HKDF key derivation.** H. Krawczyk, P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The specification for the HKDF-SHA-256 step in this lab’s hybrid text wrapper. The original proxy-re-encryption papers define the group-level delegation schemes; this KDF belongs to the exhibit’s separately described wrapper.
- **GCM authenticated encryption.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The authenticated-encryption specification for the AES-256-GCM text wrapper used with both relay constructions. Read its IV and authentication requirements separately from the group-level re-encryption equations.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [ElGamal Plain](https://systemslibrarian.github.io/crypto-lab-elgamal-plain/)
- [Threshold Decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)
- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
