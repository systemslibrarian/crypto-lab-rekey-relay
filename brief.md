7. Rekey Relay

crypto-lab-rekey-relay · ENCRYPTION

Thesis. A semi-trusted proxy transforms Alice's ciphertext for Bob without learning the plaintext in the ordinary relay. The two schemes illustrate different consequences when the proxy and Bob collude.

Construction. BBS98 (Blaze–Bleumer–Strauss, 1998) is bidirectional. AFGH (Ateniese–Fu–Green–Hohenberger, NDSS 2005 / TISSEC 2006) is pairing-based and unidirectional. The lesson uses a Type-3 adaptation of AFGH over BLS12-381.

Acts
Delegate. Alice encrypts to herself, generates rk_{A→B}, hands it to the proxy. Proxy transforms. Bob decrypts. The persistent proxy-view panel records encoded fields from the installed delegation key and the incoming and outgoing ciphertexts. Its byte counter sums those recorded fields.
Collusion. Under BBS98 the colluders recover Alice's full private key. In the AFGH construction, the colluders obtain a weaker decryption capability for Alice's original level-2 ciphertexts. Recovery of her full private key is a different claim. See the [AFGH paper, Table 1 and accompanying text](https://www.ndss-symposium.org/wp-content/uploads/2017/09/Improved-Proxy-Re-Encryption-Schemes-with-Applications-to-Secure-Distributed-Storage-Kevin-Fu.pdf#page=4) and the [lesson scope in the README](README.md).
One hop only. AFGH re-encrypts level-2 to level-1, and level-1 cannot be re-encrypted again. Try it. ALREADY_REENCRYPTED.
Delegation graph. The toy proxy knows the installed delegation endpoints. The displayed message-carrying ciphertext bytes can also link a packet across the relay.

Revocation (NEG-1). These two static teaching constructions do not revoke an already-issued capability cryptographically. The rotation exercise generates one new ciphertext under a new key. Existing ciphertexts and previously disclosed plaintext remain outside that exercise. Other PRE schemes can use conditions or time periods to support revocation.

Failure codes. RK_MISMATCH · ALREADY_REENCRYPTED · WRONG_LEVEL · COLLUSION_KEY_RECOVERED · MALFORMED_RK

Repo description.

Browser demo of BBS98 and AFGH proxy re-encryption. Compare ordinary ciphertext transformation, what collusion exposes in each scheme, and the scope of key rotation.
