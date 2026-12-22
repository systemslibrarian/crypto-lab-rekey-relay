import * as afgh from '../crypto/afgh';
import * as bbs98 from '../crypto/bbs98';
import { utf8 } from '../crypto/kem';
import {
  bytesToHex,
  g1ToBytes,
  g2ToBytes,
  gtToBytes,
  scalarToHex,
} from '../crypto/group';
import type {
  AfghCiphertext,
  AfghCiphertextL1,
  AfghCiphertextL2,
  AnyCiphertext,
  Bbs98Ciphertext,
} from '../crypto/types';
import {
  byteField,
  button,
  callout,
  card,
  details,
  el,
  h3,
  kicker,
  liveRegion,
  p,
  replace,
  verdict,
} from './dom';
import type { Lab } from './lab';
import { buildLedger, ledgerCaption } from './ledger';

/**
 * Act 1 — Delegate.
 *
 * Alice encrypts to herself, issues a re-encryption key, the proxy transforms,
 * Bob reads. Four buttons, four real cryptographic operations, and the exponent
 * ledger filling in beside them.
 *
 * Compare the message fields before and after the hop. The proxy journal
 * separately searches the recorded fields for the learner's message bytes.
 */

interface RelayState {
  ct?: AnyCiphertext;
  hopped?: AnyCiphertext;
  bbsRk?: ReturnType<typeof bbs98.rekeygen>;
  afghRk?: ReturnType<typeof afgh.rekeygen>;
  installed?: string;
}

const resetStatus = {
  fresh: 'Nothing has been encrypted yet. Press step 1 to run the real scheme against the message above.',
  pending: 'Wait for encryption to finish before issuing the delegation key.',
  'pending-retired': 'Message changed — the pending encryption was RETIRED before a result was shown. Press step 1 to encrypt the new text.',
  retired: 'Message changed — the previous ciphertext and every result below it were RETIRED. Press step 1 to run the scheme against the new text.',
};

export function renderRelay(lab: Lab, host: HTMLElement): void {
  const state: RelayState = {};
  // Every awaited operation is a candidate to finish after the learner has
  // edited or reset the exercise.  The generation makes that old completion
  // ineligible to commit UI or state.
  let generation = 0;
  let resetReason: keyof typeof resetStatus = 'fresh';

  const msg = el('textarea', {
    id: 'relay-msg',
    rows: '2',
    'aria-describedby': 'relay-msg-hint',
  });
  msg.value = lab.message;
  // A verdict that outlives the input it was computed from is a lie the page
  // tells quietly. Editing the message RETIRES everything downstream and says
  // so. The equality guard is the no-op case: an `input` event that did not
  // change the value must not throw away a fresh result.
  msg.addEventListener('input', () => {
    if (msg.value === lab.message) return;
    lab.setMessage(msg.value);
    if (state.ct || resetReason === 'retired') {
      reset('retired');
    } else if (resetReason === 'pending' || resetReason === 'pending-retired') {
      reset('pending-retired');
    } else {
      reset();
    }
  });

  const out = el('div', { role: 'region', 'aria-label': 'Relay result' });
  const ledgerBox = el('div');
  const stepNote = liveRegion('Relay step status');
  stepNote.className = 'step-note';

  const bEncrypt = button('1 · Alice encrypts', () => void encrypt(), { class: 'btn-primary' });
  const bRekey = button('2 · Alice issues rk', () => void issue(), { disabled: true });
  const bHop = button('3 · Proxy transforms', () => void transform(), { disabled: true });
  const bRead = button('4 · Bob decrypts', () => void read(), { disabled: true });
  const bReset = button('Reset', () => reset());

  const bCorrupt = button('Corrupt the rk', corruptRk, {
    class: 'btn-danger',
    disabled: true,
  });
  const bMisroute = button('Send it Carol’s ciphertext', () => void misroute(), {
    class: 'btn-danger',
    disabled: true,
  });
  const bAliceAfter = button('Alice reads it after the hop', () => void aliceAfter(), {
    class: 'btn-danger',
    disabled: true,
  });

  function setStep(n: 0 | 1 | 2 | 3 | 4): void {
    bRekey.disabled = n < 1;
    bHop.disabled = n < 2;
    bRead.disabled = n < 3;
    bCorrupt.disabled = n < 2;
    bMisroute.disabled = n < 2;
    bAliceAfter.disabled = n < 3;
  }

  function reset(reason: keyof typeof resetStatus = 'fresh'): void {
    generation += 1;
    resetReason = reason;
    delete state.ct;
    delete state.hopped;
    delete state.bbsRk;
    delete state.afghRk;
    delete state.installed;
    setStep(0);
    replace(ledgerBox);
    replace(out, reason === 'pending' ? p('Encrypting this message for Alice.') : null);
    stepNote.textContent = resetStatus[reason];
  }

  async function encrypt(): Promise<void> {
    const text = msg.value;
    const scheme = lab.scheme;
    reset('pending');
    const operation = generation;
    let ct: AnyCiphertext;
    try {
      ct = scheme === 'bbs98'
        ? await bbs98.encrypt(lab.bbs('Alice'), text)
        : await afgh.encryptLevel2(afgh.publicKey(lab.afgh('Alice')), text);
    } catch {
      if (operation !== generation) return;
      reset();
      stepNote.textContent = 'Alice could not encrypt this message. Try step 1 again.';
      replace(out, verdict('fail', 'Alice could not encrypt this message', 'Try step 1 again.'));
      return;
    }
    if (operation !== generation || msg.value !== text || lab.scheme !== scheme) return;
    state.ct = ct;
    setStep(1);
    stepNote.textContent = 'Alice has encrypted the message. Issue the delegation key in step 2.';
    showLedger('encrypted');
    replace(
      out,
      ctFields(state.ct, undefined),
      verdict(
        'pass',
        'Encrypted to Alice',
        lab.scheme === 'bbs98'
          ? 'A random G1 point M was drawn, HKDF-SHA-256 turned it into an AES-256-GCM key, and that key encrypted your text. The message field is c1 = M + [k]g, the sum of M and the masking point.'
          : 'A random element of GT was drawn, HKDF-SHA-256 turned it into an AES-256-GCM key, and that key encrypted your text. This is a LEVEL-2 ciphertext: the form that can still be re-encrypted.'
      )
    );
  }

  function issue(): void {
    generation += 1;
    delete state.hopped;
    if (lab.scheme === 'bbs98') {
      state.bbsRk = bbs98.rekeygen(lab.bbs('Alice'), lab.bbs('Bob'));
    } else {
      state.afghRk = afgh.rekeygen(lab.afgh('Alice'), afgh.publicKey(lab.afgh('Bob')));
    }
    setStep(2);
    showLedger('encrypted');
    replace(out, rkPanel());
    stepNote.textContent =
      lab.scheme === 'bbs98'
        ? 'BBS98 uses a scalar modulo the 255-bit subgroup order. This exhibit encodes it in 32 bytes. The byte width includes padding and does not set the security level.'
        : 'Look at what rk IS: a point on a curve, not a number. Alice built it from her own a1 and Bob’s PUBLISHED key — Bob was never asked.';
  }

  function transform(): void {
    if (!state.ct) return;
    const rk = lab.scheme === 'bbs98' ? state.bbsRk : state.afghRk;
    if (!rk) return;
    generation += 1;
    delete state.hopped;
    setStep(2);
    const id = lab.proxy.edgeId(lab.scheme, 'Alice', 'Bob');
    if (!lab.proxy.hasKey(id)) {
      const installed = lab.proxy.install(rk);
      if (!installed.ok) {
        stepNote.textContent = 'The proxy refused the delegation key. Details appear in the result.';
        replace(out, verdict('fail', 'The proxy refused the key', installed.detail, installed.code));
        lab.proxyChanged();
        return;
      }
    }
    state.installed = id;
    const result = lab.proxy.transform(id, state.ct);
    lab.proxyChanged();
    if (!result.ok) {
      stepNote.textContent = 'The proxy refused the transformation. Details appear in the result.';
      replace(out, verdict('fail', 'The proxy refused', result.detail, result.code));
      return;
    }
    state.hopped = result.value;
    setStep(3);
    const unchanged = sameMessageFields(state.ct, result.value);
    stepNote.textContent = unchanged
      ? 'The proxy transformed the ciphertext and the message fields match. Try Bob’s key in step 4.'
      : 'The proxy transformed the ciphertext, but the message fields differ. Check the result.';
    showLedger('transformed');
    replace(
      out,
      ctFields(result.value, state.ct),
      unchanged
        ? verdict(
            'pass',
            'Transformed — the message half did not move',
            'The group field carrying the masked key material, AES-GCM nonce, ciphertext and tag match the input byte for byte. The key half was transformed. In AFGH that half also changes group and the ciphertext becomes level 1.'
          )
        : verdict(
            'fail',
            'Message fields differ after transformation',
            'At least one message field differs from the input. Compare the fields before treating this run as evidence of an unchanged message half.'
          )
    );
  }

  async function read(): Promise<void> {
    if (!state.hopped) return;
    const operation = ++generation;
    const hopped = state.hopped;
    const scheme = lab.scheme;
    const typed = msg.value;
    stepNote.textContent = 'Wait for Bob’s readback before comparing the message bytes.';
    showLedger('transformed');
    replace(out, p('Bob is checking the transformed ciphertext.'));
    let got: string | null = null;
    try {
      if (hopped.scheme === 'bbs98') {
        got = await bbs98.decrypt(lab.bbs('Bob'), hopped);
      } else {
        const r = await afgh.decrypt(lab.afgh('Bob'), hopped as AfghCiphertext);
        got = r.ok ? r.value : null;
      }
    } catch {
      // An interrupted read cannot establish a decrypted result.
    }
    if (
      operation !== generation ||
      state.hopped !== hopped ||
      msg.value !== typed ||
      lab.scheme !== scheme
    ) return;
    if (got !== null) {
      setStep(4);
      showLedger('decrypted');
    } else {
      stepNote.textContent = 'The read did not return plaintext. Try step 4 again or start a new comparison.';
    }
    const sent = utf8.encode(typed);
    const received = utf8.encode(got ?? '');
    const match = got !== null && sent.length === received.length &&
      sent.every((byte, i) => byte === received[i]);
    if (got !== null) {
      stepNote.textContent = match
        ? 'Bob decrypted the message. ' + sent.length + ' UTF-8 bytes matched.'
        : 'Bob decrypted the message, but the displayed bytes differ from the input.';
    }
    replace(
      out,
      el('div', { class: 'grid-2' }, [
        el('div', {}, [
          el('span', { class: 'field-name', text: 'what Alice typed' }),
          el('div', { class: 'bytes relay-plaintext', text: typed }),
        ]),
        el('div', {}, [
          el('span', { class: 'field-name', text: 'what Bob decrypted' }),
          el('div', { class: `bytes relay-plaintext ${match ? 'bytes-same' : 'bytes-diff'}`, text: got ?? '(decryption failed)' }),
        ]),
      ]),
      got === null ? null : details(
        'Compare the UTF-8 bytes',
        p('The comparison encodes Alice’s input and Bob’s decoded text as UTF-8. Hex shows spaces, line breaks and characters that may be invisible in the text above.'),
        el('div', { class: 'grid-2' }, [
          byteField('Alice’s input (UTF-8 hex)', bytesToHex(sent) || '(empty)'),
          byteField('Bob’s decoded text (UTF-8 hex)', bytesToHex(received) || '(empty)'),
        ])
      ),
      match
        ? verdict(
            'pass',
            'Byte-for-byte identical',
            `${sent.length} UTF-8 bytes in, ${received.length} UTF-8 bytes out. Every byte matches. Bob decrypted the message after the relay transformed the key half. This byte comparison checks the round trip.`
          )
        : got === null
          ? verdict('fail', 'Bob could not read it', 'Decryption failed. No plaintext was returned.')
          : verdict('fail', 'The decoded message differs', 'Decryption succeeded, but the displayed UTF-8 bytes differ from the input.')
    );
  }

  function corruptRk(): void {
    if (!state.ct) return;
    const id = lab.proxy.edgeId(lab.scheme, 'Alice', 'Bob');
    let bad;
    if (lab.scheme === 'bbs98' && state.bbsRk) {
      bad = { ...state.bbsRk, value: 0n };
    } else if (state.afghRk) {
      bad = { ...state.afghRk, value: state.afghRk.value.subtract(state.afghRk.value) };
    }
    if (!bad) return;
    const installed = lab.proxy.install(bad);
    lab.proxyChanged();
    stepNote.textContent = installed.ok
      ? 'The proxy accepted an invalid key. See the result.'
      : 'The proxy refused the malformed key. See the result.';
    replace(
      out,
      installed.ok
        ? verdict('fail', 'The proxy accepted a key it should have refused', 'This is a bug, not a lesson.')
        : verdict(
            'fail',
            'Refused before ciphertext transformation',
            `${installed.detail}. The malformed key would collapse the transformed key half to the group identity. The other fields could still differ. The proxy checks the key before using it.`,
            installed.code
          ),
      installed.ok ? null : p(
        lab.proxy.hasKey(id)
          ? 'The previously installed key remains in place. Step 3 still uses that key.'
          : 'No valid key for this delegation is installed yet. Step 3 installs the valid key issued in step 2.',
        'step-note'
      )
    );
  }

  async function misroute(): Promise<void> {
    const operation = generation;
    const active = state.ct;
    const scheme = lab.scheme;
    if (!active) return;
    const id = lab.proxy.edgeId(scheme, 'Alice', 'Bob');
    const carolCt: AnyCiphertext =
      scheme === 'bbs98'
        ? await bbs98.encrypt(lab.bbs('Carol'), 'a message that was never Alice’s')
        : await afgh.encryptLevel2(afgh.publicKey(lab.afgh('Carol')), 'a message that was never Alice’s');
    if (operation !== generation || state.ct !== active || lab.scheme !== scheme) return;
    if (!lab.proxy.hasKey(id)) {
      const rk = scheme === 'bbs98' ? state.bbsRk : state.afghRk;
      if (rk) lab.proxy.install(rk);
    }
    const result = lab.proxy.transform(id, carolCt);
    lab.proxyChanged();
    stepNote.textContent = result.ok
      ? 'The proxy unexpectedly transformed Carol’s ciphertext. See the result.'
      : 'The proxy refused the mismatched key. See the result.';
    replace(
      out,
      result.ok
        ? verdict('fail', 'The proxy transformed a ciphertext it had no key for', 'This is a bug, not a lesson.')
        : verdict(
            'fail',
            'Refused — the key does not match the ciphertext',
            `${result.detail}. The relay checked the ciphertext holder against the key’s source and refused before transformation. A mismatched key could otherwise produce bytes that the intended recipient cannot authenticate and open.`,
            result.code
          )
    );
  }

  async function aliceAfter(): Promise<void> {
    const hopped = state.hopped;
    if (!hopped) return;
    const operation = generation;
    const typed = msg.value;
    let got: string | null;
    if (hopped.scheme === 'bbs98') {
      got = await bbs98.decrypt(lab.bbs('Alice'), hopped);
    } else {
      const r = await afgh.decrypt(lab.afgh('Alice'), hopped);
      got = r.ok ? r.value : null;
    }
    if (
      operation !== generation ||
      state.hopped !== hopped ||
      msg.value !== typed ||
      lab.scheme !== hopped.scheme
    ) return;
    stepNote.textContent = got === null
      ? 'Alice could not open Bob’s transformed copy.'
      : 'Alice unexpectedly opened Bob’s transformed copy. See the result.';
    replace(
      out,
      got === null
        ? verdict(
            'caution',
            'Alice could not open Bob’s transformed copy',
            'Alice can still open an original ciphertext she kept. This check uses only Bob’s copy. ' +
              'The AFGH paper calls the ability to open the transformed copy original access. ' +
              'It describes an additional ciphertext term that can provide original access for these schemes.'
          )
        : verdict('fail', 'Alice unexpectedly opened Bob’s transformed copy', 'Please report this result.')
    );
  }

  function showLedger(stage: 'encrypted' | 'transformed' | 'decrypted'): void {
    replace(
      ledgerBox,
      buildLedger(lab.scheme, stage),
      el('p', { class: 'step-note', text: ledgerCaption(lab.scheme, stage) })
    );
  }

  function rkPanel(): HTMLElement {
    if (lab.scheme === 'bbs98' && state.bbsRk) {
      return el('div', {}, [
        byteField('rk (a SCALAR mod r, 32 bytes)', scalarToHex(state.bbsRk.value)),
        verdict(
          'caution',
          'Generating this required BOTH private keys',
          'Generating this key uses both private keys. The printed scalar delegates from Alice to Bob. The reverse direction uses its modular inverse, which is why the construction is bidirectional.'
        ),
      ]);
    }
    if (state.afghRk) {
      return el('div', {}, [
        byteField('rk (a POINT in G2, 96 bytes compressed)', bytesToHex(g2ToBytes(state.afghRk.value))),
        verdict(
          'pass',
          'Generated from Alice’s secret and Bob’s PUBLIC key alone',
          'Bob supplies only his public G2 point. This makes delegation non-interactive. Protection of Alice’s full private key is a separate property of the original AFGH construction under its stated assumptions. A colluding relay and recipient can still gain a weaker decryption capability.'
        ),
      ]);
    }
    return el('div');
  }

  const intro = card('intro');
  intro.appendChild(kicker('Act 1 — Delegate'));
  intro.appendChild(h3('Hand the courier a locked box, not the key'));
  intro.appendChild(
    p(
      'Alice keeps encrypted files on a server that cannot decrypt them, because it does not have her key — that is the point of putting them there encrypted. Now she wants Bob to read one. The clumsy answers are to send Bob her private key, or to download, decrypt and re-encrypt everything herself. Proxy re-encryption is the third answer: she hands a semi-trusted relay one small value that lets it convert her ciphertext into Bob’s, without passing the plaintext through the relay in this exercise. The relay still sees the delegation and the ciphertexts.'
    )
  );
  intro.appendChild(
    p(
      'Run the four steps below. BBS98 uses scalar multiplication in BLS12-381 G1. AFGH uses a pairing between G1 and G2. Both exercises wrap your text with HKDF-SHA-256 and AES-256-GCM.'
    )
  );
  host.appendChild(intro);

  const controls = card();
  controls.appendChild(el('label', { for: 'relay-msg', text: 'Message Alice is encrypting' }));
  controls.appendChild(msg);
  controls.appendChild(
    el('p', {
      id: 'relay-msg-hint',
      class: 'hint',
      text: 'The proxy panel searches for the current message bytes. Editing the message or pressing Reset clears the current steps and result. Both actions leave the proxy journal and stored delegations in place. New keys for everyone clears both.',
    })
  );
  controls.appendChild(
    el('div', { class: 'row', role: 'group', 'aria-label': 'Relay steps' }, [
      bEncrypt,
      bRekey,
      bHop,
      bRead,
      bReset,
    ])
  );
  controls.appendChild(stepNote);
  host.appendChild(controls);

  const mech = card();
  mech.appendChild(kicker('The mechanism'));
  mech.appendChild(h3('What the proxy actually does to the exponent'));
  mech.appendChild(ledgerBox);
  host.appendChild(mech);

  const results = card();
  results.appendChild(kicker('Result'));
  results.appendChild(out);
  host.appendChild(results);

  const breakIt = card();
  breakIt.appendChild(kicker('Break it yourself'));
  breakIt.appendChild(h3('Three ways to make the relay refuse'));
  breakIt.appendChild(
    p(
      'Each of these runs against the same real code path the working relay uses. None of them is a simulated error message.',
      'hint'
    )
  );
  breakIt.appendChild(
    el('div', { class: 'row', role: 'group', 'aria-label': 'Failure paths' }, [
      bCorrupt,
      bMisroute,
      bAliceAfter,
    ])
  );
  host.appendChild(breakIt);

  host.appendChild(
    details(
      'Why the message has to be wrapped in AES-GCM at all',
      p(
        'BBS98 takes a point in G1 as its plaintext and AFGH takes an element in GT. Your text is a byte string. This exhibit uses a hybrid design so that the relay scheme carries key material and a symmetric cipher handles your message bytes.'
      ),
      p(
        'The scheme carries a random group element M. HKDF-SHA-256 derives a 256-bit key from the encoding of M, and AES-256-GCM encrypts the message bytes with that key. This wrapper is specific to the exhibit. HPKE, specified in RFC 9180, defines its own encapsulation, key schedule and wire inputs. The Vectors tab checks the same WebCrypto HKDF and AES-GCM primitives. The relay wrapper is covered separately by round trips because it also supplies a fixed published extract salt and scheme-specific expand info, generates the IV, binds application AAD, and performs authenticated opening.'
      ),
      p(
        'AES-GCM authenticates the unchanged ciphertext component as additional authenticated data. The recipient uses the ciphertext and its private key to recover the secret group element M, and HKDF takes the encoding of M as input. The unchanged public component alone cannot supply the AES key. Changing just that component also changes the recovered M, so its separate authentication is defense in depth for this wrapper.'
      )
    )
  );

  host.appendChild(
    details(
      'How AFGH was moved onto an asymmetric pairing',
      p(
        'AFGH is written for a SYMMETRIC pairing, e: G × G → GT, where both arguments come from the same group. BLS12-381 is Type-3: e: G1 × G2 → GT, with no efficiently computable map between G1 and G2. A pairing call takes one element from each source group. The construction can assign its two source-group roles in either order.'
      ),
      p(
        'Three constraints settle it. First, re-encryption IS the pairing e(alpha, rk), so the level-2 ciphertext component and the re-encryption key must sit in OPPOSITE source groups. Second, the public key’s first component must live in GT rather than in a source group: publishing g2^a1 would publish the collusion weak key itself, and anyone holding the public key could then open every level-2 ciphertext — which is also why a1 and a2 have to be drawn independently. Third, efficiency breaks the remaining tie: alpha is emitted once per message and rk once per delegation, so alpha takes the cheaper 48-byte G1 and rk the 96-byte G2.'
      ),
      p(
        'The mirror assignment puts alpha in G2 and rk in G1. With these encodings it adds 48 bytes to each level-2 ciphertext and saves 48 bytes on each delegation key. The exponent equations are the same and the transformed key half stays in GT.'
      ),
      p(
        'AFGH prove semantic security under an extended decisional bilinear Diffie-Hellman assumption (eDBDH) for the original symmetric-pairing scheme. The exhibit gives no security reduction for this Type-3 adaptation or its local message wrapper.'
      )
    )
  );

  host.appendChild(
    callout(
      'scope',
      el('strong', { text: 'What the round trip does not prove. ' }),
      'A working round trip is a correctness demonstration, not a security proof. The byte comparison checks the round trip. The proxy journal shows the fields handed to the relay in this run. BBS98 motivates its construction using the ElGamal setting. AFGH prove a security result under eDBDH for their original symmetric-pairing construction. That proof does not automatically cover this exhibit’s asymmetric pairing and local wrapper. Neither paper claims CCA2 security, and neither makes any guarantee about deliberately malformed ciphertexts.'
    )
  );

  reset();
}

// ── ciphertext rendering ───────────────────────────────────────────────────

function sameMessageFields(before: AnyCiphertext, after: AnyCiphertext): boolean {
  if (before.scheme !== after.scheme) return false;
  const messageBytes = (ct: AnyCiphertext): Uint8Array =>
    ct.scheme === 'bbs98' ? g1ToBytes(ct.c1) : gtToBytes(ct.beta);
  const same = (a: Uint8Array, b: Uint8Array): boolean =>
    a.length === b.length && a.every((byte, i) => byte === b[i]);
  return same(messageBytes(before), messageBytes(after)) &&
    same(before.payload.iv, after.payload.iv) && same(before.payload.ct, after.payload.ct);
}

function appendPayload(box: HTMLElement, ct: AnyCiphertext, before?: AnyCiphertext): void {
  const fields = [
    ['AES-GCM nonce', ct.payload.iv, before?.payload.iv],
    ['AES-GCM ciphertext + tag', ct.payload.ct, before?.payload.ct],
  ] as const;
  for (const [name, data, previous] of fields) {
    const hex = bytesToHex(data);
    box.appendChild(byteField(name, hex, previous ? (bytesToHex(previous) === hex ? 'same' : 'diff') : undefined));
  }
}

function ctFields(ct: AnyCiphertext, before?: AnyCiphertext): HTMLElement {
  const box = el('div');
  if (ct.scheme === 'bbs98') {
    const prev = before?.scheme === 'bbs98' ? (before as Bbs98Ciphertext) : undefined;
    const c1 = bytesToHex(g1ToBytes(ct.c1));
    const c2 = bytesToHex(g1ToBytes(ct.c2));
    box.appendChild(
      byteField('c1 — message half (G1)', c1, prev ? (bytesToHex(g1ToBytes(prev.c1)) === c1 ? 'same' : 'diff') : undefined)
    );
    box.appendChild(
      byteField('c2 — key half (G1)', c2, prev ? (bytesToHex(g1ToBytes(prev.c2)) === c2 ? 'same' : 'diff') : undefined)
    );
    appendPayload(box, ct, prev);
    return box;
  }
  const prev = before?.scheme === 'afgh' ? before : undefined;
  const beta = bytesToHex(gtToBytes(ct.beta));
  const prevBeta = prev ? bytesToHex(gtToBytes(prev.beta)) : undefined;
  box.appendChild(
    byteField(
      `beta — message half (GT, ${gtToBytes(ct.beta).length} bytes)`,
      beta,
      prevBeta ? (prevBeta === beta ? 'same' : 'diff') : undefined
    )
  );
  box.appendChild(
    ct.level === 2
      ? byteField(
          'alpha — key half (G1, level 2)',
          bytesToHex(g1ToBytes((ct as AfghCiphertextL2).alpha)),
          prev && prev.level === 2 ? 'same' : undefined
        )
      : byteField(
          'alpha — key half (GT, level 1)',
          bytesToHex(gtToBytes((ct as AfghCiphertextL1).alpha)),
          prev ? 'diff' : undefined
        )
  );
  appendPayload(box, ct, prev);
  if (prev && prev.level === 2 && ct.level === 1) {
    box.appendChild(
      el('p', {
        class: 'step-note',
        text: 'The key half moved from the 48-byte G1 encoding to the 576-byte GT encoding. The relay accepts level-2 inputs from the source groups, so this level-1 ciphertext cannot be relayed again.',
      })
    );
  }
  return box;
}
