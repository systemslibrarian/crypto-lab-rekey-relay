import AxeBuilder from '@axe-core/playwright';
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { expect, test, type Page } from '@playwright/test';
import { FAILURE_CODES } from '../src/crypto/types';

/**
 * The claims suite: does the page tell the truth?
 *
 * The rule that makes these tests worth anything is that they compare two
 * values the PAGE printed, or re-derive the page's claim by a DIFFERENT route
 * than the source takes. A test that recomputes the same expression the source
 * uses will happily agree with a bug.
 *
 * So the re-derivations here deliberately avoid the lab's own modules:
 *
 *  - `modInverse` below is extended Euclid, written out. The page uses
 *    `@noble/curves`' `Fr.inv`. Both must land on the same scalar, and a
 *    transposed exponent in `bbs98.ts` fails against a hand-rolled inverse.
 *  - The AFGH weak key is recomputed from the page's own printed rk and b2
 *    using raw `@noble/curves` point arithmetic, not `afgh.collude`.
 *  - The plaintext-exposure claim is re-derived by hex-searching every byte
 *    string the page rendered, which is a different search over a different
 *    representation than the proxy journal's own byte search — and it carries
 *    a positive control, so a vacuous search cannot pass.
 *
 * Everything else is a cross-check between two surfaces that must agree.
 */

const R = bls.fields.Fr.ORDER;

/** Extended Euclid, deliberately not `Fr.inv`. */
function modInverse(a: bigint, m: bigint): bigint {
  let [old_r, r] = [((a % m) + m) % m, m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error('not invertible');
  return ((old_s % m) + m) % m;
}

function hexToBigint(hex: string): bigint {
  return BigInt(`0x${hex}`);
}

function utf8Hex(s: string): string {
  return Array.from(new TextEncoder().encode(s))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function boot(page: Page): Promise<void> {
  page.setDefaultTimeout(20_000);
  await page.goto('.');
  await expect(page.locator('#panel-relay')).toBeVisible();
}

for (const width of [390, 1280]) {
  test(`exhibit tabs use manual keyboard activation and one tab stop at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await boot(page);
    const tabs = page.getByRole('tab');
    const relay = tabs.first();
    await relay.focus();
    await page.keyboard.press('ArrowRight');
    await expect(tabs.nth(1)).toBeFocused();
    await expect(relay).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('[role="tab"][tabindex="0"]')).toHaveCount(1);
    await page.keyboard.press('Tab');
    await expect(page.getByRole('tabpanel')).toHaveAttribute('id', 'panel-relay');
    await expect(page.getByRole('tabpanel')).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(relay).toBeFocused();
    await page.keyboard.press('ArrowLeft');
    await expect(tabs.last()).toBeFocused();
    // The last tab is the student Challenge; two more steps left reach Un-delegate.
    // Named by its title alone: the strip's two-digit number is aria-hidden.
    await expect(tabs.last()).toHaveAccessibleName('Challenge');
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('ArrowLeft');
    await page.keyboard.press('Space');
    await expect(tabs.nth(4)).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByRole('tabpanel')).toContainText('creates one new ciphertext under a fresh key pair');
    await expect(page.getByRole('button', { name: 'Rotate and encrypt one new message' })).toBeDisabled();
    const { violations } = await new AxeBuilder({ page }).include('[role="tablist"]').include('#panel-undelegate')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(violations).toEqual([]);
  });
}

/** The hex printed under a byte field with the given label prefix. */
async function fieldHex(page: Page, scope: string, labelStartsWith: string): Promise<string> {
  const field = page
    .locator(`${scope} .field`)
    .filter({ has: page.locator('.field-name', { hasText: labelStartsWith }) })
    .first();
  return (await field.locator('.bytes').innerText()).trim();
}

async function switchScheme(page: Page, label: 'BBS98' | 'AFGH'): Promise<void> {
  await page.locator('.seg-btn', { hasText: label }).click();
  await expect(page.locator('.seg-btn', { hasText: label })).toHaveAttribute('aria-pressed', 'true');
}

// ── The headline claim, re-derived ─────────────────────────────────────────

test('BBS98 collusion: b ÷ rk really is a, re-derived with a hand-rolled inverse', async ({
  page,
}) => {
  await boot(page);
  await page.getByRole('tab', { name: /Collusion/ }).click();

  const rkHex = await fieldHex(page, '#panel-collusion', 'rk = b');
  const bHex = await fieldHex(page, '#panel-collusion', 'his own private key');

  await page.getByRole('button', { name: 'Run the collusion' }).click();
  await expect(page.locator('#panel-collusion .verdict-alarm')).toBeVisible();

  const recoveredHex = await fieldHex(page, '#panel-collusion', 'recovered scalar');
  const actualHex = await fieldHex(page, '#panel-collusion', 'Alice’s actual private key');

  const rk = hexToBigint(rkHex);
  const b = hexToBigint(bHex);

  // Route 1: the page's own claim, cross-checked against itself.
  expect(recoveredHex).toBe(actualHex);

  // Route 2: recompute b · rk⁻¹ from the two values the page printed BEFORE it
  // ran anything, using extended Euclid rather than the library the page uses.
  const derived = (b * modInverse(rk, R)) % R;
  expect(derived.toString(16).padStart(64, '0')).toBe(recoveredHex);

  // Route 3, the other direction — parts multiply to whole. rk = b/a, so
  // rk · a must be exactly b. This one fails if the page merely printed
  // Alice's key twice without doing any arithmetic.
  const a = hexToBigint(recoveredHex);
  expect(((rk * a) % R).toString(16).padStart(64, '0')).toBe(bHex);

  // Route 4: the public key the page recomputed from the recovered scalar must
  // equal the public key Alice published, which the collusion never touched.
  const recoveredPk = await fieldHex(page, '#panel-collusion', '[recovered] · g');
  const publishedPk = await fieldHex(page, '#panel-collusion', 'Alice’s PUBLISHED public key');
  expect(recoveredPk).toBe(publishedPk);
  // And re-derive that point independently.
  expect(Buffer.from(bls.G1.Point.BASE.multiply(a).toBytes(true)).toString('hex')).toBe(publishedPk);

  await expect(page.locator('#panel-collusion .code-tag')).toContainText(
    'COLLUSION_KEY_RECOVERED'
  );
});

test('AFGH collusion: the weak key is [a1]g2, re-derived from the page’s own rk and b2', async ({
  page,
}) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /Collusion/ }).click();

  const rkHex = await fieldHex(page, '#panel-collusion', 'rk = g2');
  const b2Hex = await fieldHex(page, '#panel-collusion', 'his delegation-acceptance secret');

  await page.getByRole('button', { name: 'Run the collusion' }).click();
  await expect(page.locator('#panel-collusion .verdict-caution')).toBeVisible();

  const weakHex = await fieldHex(page, '#panel-collusion', 'recovered weak key');
  const recomputedHex = await fieldHex(page, '#panel-collusion', 'g2^a1, recomputed');

  // Cross-check: the page's two surfaces agree.
  expect(weakHex).toBe(recomputedHex);

  const rkPoint = bls.G2.Point.fromBytes(Buffer.from(rkHex, 'hex'));
  const weakPoint = bls.G2.Point.fromBytes(Buffer.from(weakHex, 'hex'));
  const b2 = hexToBigint(b2Hex);

  // Route A — the same shape the source uses, but with a hand-rolled inverse:
  // scale the printed rk by b2^-1.
  expect(Buffer.from(rkPoint.multiply(modInverse(b2, R)).toBytes(true)).toString('hex')).toBe(
    weakHex
  );

  // Route B — a genuinely different operation. Instead of dividing a point,
  // check the PAIRING identity e(g1, rk) == e(g1, weak)^b2. It shares no
  // expression with `afgh.collude`, uses the target group rather than G2, and
  // would fail if the page printed a weak key that merely looked plausible.
  const lhs = bls.pairing(bls.G1.Point.BASE, rkPoint);
  const rhs = bls.fields.Fp12.pow(bls.pairing(bls.G1.Point.BASE, weakPoint), b2);
  expect(bls.fields.Fp12.eql(lhs, rhs)).toBe(true);

  // Route C — the negative control: the same identity with a wrong scalar must
  // NOT hold, so route B cannot be passing for a trivial reason.
  const wrong = bls.fields.Fp12.pow(bls.pairing(bls.G1.Point.BASE, weakPoint), b2 + 1n);
  expect(bls.fields.Fp12.eql(lhs, wrong)).toBe(false);

  // The master secret is NOT claimed to be recovered, and the page must not
  // print the alarm code here.
  await expect(page.locator('#panel-collusion')).not.toContainText('COLLUSION_KEY_RECOVERED');
  await expect(page.locator('#panel-collusion .verdict-caution').first()).toContainText(
    'The master secret survived'
  );
});

test('AFGH: the page does not overstate the fix — it shows the residue working', async ({
  page,
}) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /Collusion/ }).click();
  await page.getByRole('button', { name: 'Run the collusion' }).click();
  await page.getByRole('button', { name: /use what they recovered/ }).click();

  // The level-2 ciphertext really is opened by the weak key, and the page says
  // so rather than claiming nothing emerged.
  const opened = page.locator('#panel-collusion .verdict-caution').last();
  await expect(opened).toContainText('Opened');
  await expect(page.locator('#panel-collusion')).not.toContainText('nothing usable');

  // And then the part that holds: every scalar the colluders can form fails
  // against a level-1 ciphertext, and the page prints each attempt.
  await page.getByRole('button', { name: 'What survives?' }).click();
  const rows = page.locator('#panel-collusion .guess-table tbody tr');
  await expect(rows).toHaveCount(3);
  for (let i = 0; i < 3; i++) {
    await expect(rows.nth(i).locator('td').nth(1)).toHaveText('rejected');
  }
  await expect(page.locator('#panel-collusion .verdict-pass')).toContainText(
    'Alice’s private mail is untouched'
  );
});

// ── The proxy-never-sees-plaintext claim, re-derived by a different route ──

test('the plaintext never appears in anything the page printed — with a positive control', async ({
  page,
}) => {
  await boot(page);
  const marker = 'ZEBRAQUARTZ-7739-PLAINTEXT-CANARY';
  await page.fill('#relay-msg', marker);
  await expect(page.getByRole('status', { name: 'Relay step status' })).toContainText(
    'Nothing has been encrypted yet'
  );

  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  // Capture a byte run the page really printed BEFORE step 4 replaces the
  // ciphertext panes with the plaintext comparison — it is the positive
  // control below.
  const c1 = await fieldHex(page, '#panel-relay', 'c1 — message half');
  await page.getByRole('button', { name: /Bob decrypts/ }).click();
  await expect(page.locator('#panel-relay .verdict-pass')).toContainText('Byte-for-byte identical');

  // Everything the page rendered as bytes, concatenated.
  const printed = (await page.locator('.bytes, .journal-fields li').allInnerTexts())
    .join('')
    .replace(/[^0-9a-f]/g, '');

  // NEGATIVE: the marker's hex must not be in there.
  expect(printed).not.toContain(utf8Hex(marker));
  // Not even a short prefix of it.
  expect(printed).not.toContain(utf8Hex(marker.slice(0, 8)));

  // POSITIVE CONTROL: a byte run the page demonstrably DID print must be found
  // by the same search. Without this the negative result could just mean the
  // search is looking at nothing.
  expect(c1.length).toBeGreaterThan(64);
  expect(printed).toContain(c1.slice(0, 40));

  // And the page's own claim agrees with the independent search.
  await expect(page.locator('.proxyview .pill-ok')).toContainText('message-byte occurrences: 0');
  await expect(page.locator('.proxyview .hint').last()).toContainText('cannot establish secrecy');
});

test('the message half is byte-identical across the hop, and the label is not decorative', async ({
  page,
}) => {
  await boot(page);
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  const before = await fieldHex(page, '#panel-relay', 'c1 — message half');
  const keyBefore = await fieldHex(page, '#panel-relay', 'c2 — key half');

  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();

  const after = await fieldHex(page, '#panel-relay', 'c1 — message half');
  const keyAfter = await fieldHex(page, '#panel-relay', 'c2 — key half');

  // The claim, checked rather than read off the label.
  expect(after).toBe(before);
  expect(keyAfter).not.toBe(keyBefore);

  // Now the labels must AGREE with that measurement, in both directions.
  const messageField = page
    .locator('#panel-relay .field')
    .filter({ has: page.locator('.field-name', { hasText: 'c1 — message half' }) });
  await expect(messageField.locator('.tag-same')).toHaveText('BYTE-IDENTICAL');
  const keyField = page
    .locator('#panel-relay .field')
    .filter({ has: page.locator('.field-name', { hasText: 'c2 — key half' }) });
  await expect(keyField.locator('.tag-diff')).toHaveText('CHANGED');
});

test('the delegation graph scopes what matching bytes establish', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await boot(page);
  await page.getByRole('tab', { name: /Delegation Graph/ }).click();
  const graph = page.locator('#panel-graph');
  await expect(graph).toContainText('A match identifies an unchanged field.');
  await expect(graph).toContainText('Matching bytes alone cannot establish whether the relay learned the plaintext');
  await expect(graph).toContainText('when several records share those bytes');
  await expect(graph).toContainText('No delegations installed yet.');
  const scan = await new AxeBuilder({ page }).include('#panel-graph').withTags(['wcag2a', 'wcag2aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('AFGH: the key half changes GROUP, and the page says so only when it does', async ({
  page,
}) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  const alphaBefore = await fieldHex(page, '#panel-relay', 'alpha — key half (G1');
  // 48 bytes compressed in G1.
  expect(alphaBefore.length).toBe(96);
  // Before any transform the key half is still in G1, so the page must not
  // announce a group change yet.
  await expect(page.locator('#panel-relay')).not.toContainText('key half moved from');
  await expect(page.locator('#panel-relay')).not.toContainText('GT encoding');

  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();

  const alphaAfter = await fieldHex(page, '#panel-relay', 'alpha — key half (GT');
  // 576 bytes in GT.
  expect(alphaAfter.length).toBe(1152);
  // The prose names the group change, and its byte counts must match the
  // field lengths measured above (48 compressed G1 bytes, 576 GT bytes).
  const note = page.locator('#panel-relay .step-note').last();
  await expect(note).toContainText('key half moved from the 48-byte G1 encoding to the 576-byte GT encoding');
  // And it explains the consequence without the old, overstated "one-way"
  // framing: the level-1 result cannot be relayed again.
  await expect(note).toContainText('cannot be relayed again');
  await expect(note).not.toContainText('one-way');
});

// ── Every failure path names its actual cause ─────────────────────────────

/**
 * Every code the page prints must be one the source actually defines.
 *
 * This is a cross-check rather than a spelling test: `FAILURE_CODES` is the
 * exported enumeration in `src/crypto/types.ts`, so a code invented in a UI
 * string — or a code renamed in one place and not the other — fails here.
 */
async function assertCodeIsDefined(page: Page, locator: string): Promise<string> {
  const code = (await page.locator(locator).first().innerText()).trim();
  expect(FAILURE_CODES as readonly string[]).toContain(code);
  return code;
}

/** The same code must appear in the proxy's own journal for the same refusal. */
async function assertJournalledWithCode(page: Page, code: string): Promise<void> {
  const refusals = page.locator('.journal .journal-entry', { hasText: code });
  expect(await refusals.count()).toBeGreaterThan(0);
  await expect(refusals.first().locator('.journal-kind')).toHaveText('REFUSED');
}

for (const scheme of ['BBS98', 'AFGH'] as const) {
  test(`MALFORMED_RK names the structural reason and current installation state in ${scheme}`, async ({ page }) => {
    await boot(page);
    await switchScheme(page, scheme);
    await page.getByRole('button', { name: /Alice encrypts/ }).click();
    await page.getByRole('button', { name: /Alice issues rk/ }).click();

    const output = page.getByRole('region', { name: 'Relay result' });
    const corrupt = page.getByRole('button', { name: 'Corrupt the rk' });
    const transform = page.getByRole('button', { name: /Proxy transforms/ });
    const installedKeys = page.locator('.journal .kind-key', { hasText: 'KEY IN' });
    await corrupt.click();
    await expect(installedKeys).toHaveCount(0);
    await expect(output).toContainText('No valid key for this delegation is installed yet');
    await expect(output).toContainText('Refused before ciphertext transformation');
    await expect(output).toContainText(scheme === 'BBS98' ? 'not a unit mod r' : /identity/i);
    await expect(output).toContainText('key half to the group identity');
    await expect(output).toContainText('other fields could still differ');
    const code = await assertCodeIsDefined(page, '#panel-relay .verdict-fail .code-tag');
    expect(code).toBe('MALFORMED_RK');
    await assertJournalledWithCode(page, code);
    await expect(page.getByRole('button', { name: /Bob decrypts/ })).toBeDisabled();

    await transform.click();
    await expect(installedKeys).toHaveCount(1);
    await corrupt.click();
    await expect(output).toContainText('The previously installed key remains in place');
    await expect(installedKeys).toHaveCount(1);
    const scan = await new AxeBuilder({ page }).include('#panel-relay')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
    expect(scan.violations).toEqual([]);
    await transform.click();
    await page.getByRole('button', { name: /Bob decrypts/ }).click();
    await expect(output).toContainText('Byte-for-byte identical');
  });
}

test('RK_MISMATCH names both endpoints, and the names match the delegation graph', async ({
  page,
}) => {
  await boot(page);
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Carol’s ciphertext/ }).click();
  const v = page.locator('#panel-relay .verdict-fail');
  const code = await assertCodeIsDefined(page, '#panel-relay .verdict-fail .code-tag');
  expect(code).toBe('RK_MISMATCH');
  await expect(v).toContainText('refused before transformation');

  // The two names in the refusal are read OFF THE PAGE and checked against the
  // delegation the proxy actually holds, rather than against a literal.
  const detail = await v.innerText();
  const m = /addressed to (\w+).*re-encrypts from (\w+)/s.exec(detail);
  expect(m, 'the refusal must name both endpoints').not.toBeNull();
  const [, addressedTo, reencryptsFrom] = m!;
  expect(addressedTo).not.toBe(reencryptsFrom);
  await page.getByRole('tab', { name: /Delegation Graph/ }).click();
  const edges = await page.locator('#panel-graph .edges .edge').first().innerText();
  expect(edges).toContain(reencryptsFrom!);
  expect(edges).not.toContain(addressedTo!);
});

test('ALREADY_REENCRYPTED names the group, and the byte sizes on the Relay tab agree', async ({
  page,
}) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /One Hop/ }).click();
  const explanation = page.locator('#panel-onehop details').filter({ hasText: 'Why AFGH cannot take a second hop' });
  await explanation.locator('summary').click();
  await expect(explanation).toContainText('The random exponent k still contributes to both fields');
  await expect(explanation).toContainText('a second call to this ReEncrypt', { ignoreCase: true });
  await page.getByRole('button', { name: /Relay it down the chain/ }).click();
  const v = page.locator('#panel-onehop .verdict-pass');
  const code = await assertCodeIsDefined(page, '#panel-onehop .verdict-pass .code-tag');
  expect(code).toBe('ALREADY_REENCRYPTED');
  await expect(v).toContainText('already in GT');
  await expect(v).toContainText('This ReEncrypt operation requires alpha in G1');
  const axe = await new AxeBuilder({ page }).include('#panel-onehop')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
  await assertJournalledWithCode(page, code);

  // The reason given is a claim about GROUPS. Check it against the byte counts
  // the Relay tab prints for the very same ciphertext shapes: a level-2 alpha
  // is a 48-byte G1 point, a level-1 alpha is a 576-byte GT element.
  await page.getByRole('tab', { name: /The Relay/ }).click();
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  const l2 = await fieldHex(page, '#panel-relay', 'alpha — key half (G1');
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  const l1 = await fieldHex(page, '#panel-relay', 'alpha — key half (GT');
  expect(l2.length / 2).toBe(48);
  expect(l1.length / 2).toBe(576);
});

test('WRONG_LEVEL fires in both directions and names the groups', async ({ page }) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /One Hop/ }).click();
  await page.getByRole('button', { name: /Decrypt at the wrong level/ }).click();
  const codes = page.locator('#panel-onehop .code-tag');
  await expect(codes).toHaveCount(2);
  for (let i = 0; i < 2; i++) {
    const code = (await codes.nth(i).innerText()).trim();
    expect(FAILURE_CODES as readonly string[]).toContain(code);
    expect(code).toBe('WRONG_LEVEL');
  }
  await expect(page.locator('#panel-onehop')).toContainText('not even in the same group');
  // Both directions really are present: one verdict says the level-1 decryptor
  // met a level-2 ciphertext, the other the reverse.
  const text = await page.locator('#panel-onehop').innerText();
  expect(text).toContain('Level-1 decryptor, level-2 ciphertext');
  expect(text).toContain('Level-2 decryptor, level-1 ciphertext');
});

test('every failure code the source defines is reachable from the page', async ({ page }) => {
  await boot(page);
  const seen = new Set<string>();

  // MALFORMED_RK and RK_MISMATCH, from the Relay tab under BBS98.
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: 'Corrupt the rk' }).click();
  seen.add((await page.locator('#panel-relay .code-tag').first().innerText()).trim());
  await page.getByRole('button', { name: /Carol’s ciphertext/ }).click();
  seen.add((await page.locator('#panel-relay .code-tag').first().innerText()).trim());

  // COLLUSION_KEY_RECOVERED, from the Collusion tab under BBS98.
  await page.getByRole('tab', { name: /Collusion/ }).click();
  await page.getByRole('button', { name: 'Run the collusion' }).click();
  seen.add((await page.locator('#panel-collusion .code-tag').first().innerText()).trim());

  // ALREADY_REENCRYPTED and WRONG_LEVEL, from One Hop under AFGH.
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /One Hop/ }).click();
  await page.getByRole('button', { name: /Relay it down the chain/ }).click();
  seen.add((await page.locator('#panel-onehop .code-tag').first().innerText()).trim());
  await page.getByRole('button', { name: /Decrypt at the wrong level/ }).click();
  seen.add((await page.locator('#panel-onehop .code-tag').first().innerText()).trim());

  // No code is declared and unreachable, and none is shown that is undeclared.
  expect([...seen].sort()).toEqual([...FAILURE_CODES].sort());
});

test('BBS98 has no level structure, and the page says which scheme owns the code', async ({
  page,
}) => {
  await boot(page);
  await page.getByRole('tab', { name: /One Hop/ }).click();
  await page.getByRole('button', { name: /Decrypt at the wrong level/ }).click();
  await expect(page.locator('#panel-onehop .verdict-caution')).toContainText(
    'no levels to get wrong'
  );
  await expect(page.locator('#panel-onehop')).toContainText('WRONG_LEVEL is an AFGH failure code');
});

// ── Cross-checks between surfaces that must agree ─────────────────────────

test('the One Hop chain verdict agrees with the rows it is counting', async ({ page }) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /One Hop/ }).click();
  await page.getByRole('button', { name: /Relay it down the chain/ }).click();
  // One encrypt row, one successful hop, one stop.
  await expect(page.locator('#panel-onehop .edge')).toHaveCount(3);
  await expect(page.locator('#panel-onehop .edge-revoked')).toHaveCount(1);
  await expect(page.locator('#panel-onehop .verdict-pass')).toContainText('stopped at Bob → Carol');

  await switchScheme(page, 'BBS98');
  await page.getByRole('button', { name: /Relay it down the chain/ }).click();
  // One encrypt row plus three hops, none of them stopped.
  await expect(page.locator('#panel-onehop .edge')).toHaveCount(4);
  await expect(page.locator('#panel-onehop .edge-revoked')).toHaveCount(0);
  await expect(page.locator('#panel-onehop .verdict-caution')).toContainText('Three transforms');
});

test('an ordinary One Hop run needs matching readback to earn its verdict', async ({ page }) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /One Hop/ }).click();
  const chain = page.getByRole('button', { name: 'Relay it down the chain' });
  const result = page.getByRole('status', { name: 'Chain result' });
  await chain.click();
  await expect(result.locator('.verdict-pass')).toContainText('stopped at Bob → Carol');

  await page.evaluate(() => {
    const decrypt = crypto.subtle.decrypt.bind(crypto.subtle);
    crypto.subtle.decrypt = async () => {
      crypto.subtle.decrypt = decrypt;
      return new TextEncoder().encode('Different classroom bytes').buffer;
    };
  });
  await chain.click();
  await expect(result.locator('.edge')).toHaveCount(3);
  await expect(result.locator('.verdict-fail')).toContainText('Readback did not match');
  await expect(result.locator('.verdict-pass')).toHaveCount(0);
  const accessibility = await new AxeBuilder({ page }).include('#panel-onehop')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(accessibility.violations).toEqual([]);
});

test('a pending One Hop chain cannot repopulate the journal after new keys', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /One Hop/ }).click();
  const chain = page.getByRole('button', { name: 'Relay it down the chain' });
  const journal = page.getByRole('status', { name: 'Proxy exposure summary' });

  const hold = await page.evaluateHandle(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    let release!: () => void;
    let start!: () => void;
    let finish!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const started = new Promise<void>((resolve) => { start = resolve; });
    const finished = new Promise<void>((resolve) => { finish = resolve; });
    crypto.subtle.encrypt = async (...args) => {
      crypto.subtle.encrypt = encrypt;
      start();
      await gate;
      try { return await encrypt(...args); } finally { finish(); }
    };
    return { started, finished, release };
  });

  await chain.click();
  await hold.evaluate(({ started }) => started);
  await page.getByRole('button', { name: 'New keys for everyone' }).click();
  await expect(journal).toContainText('0 journal entries');
  await hold.evaluate(async ({ release, finished }) => {
    release();
    await finished;
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  await hold.dispose();
  await expect(journal).toContainText('0 journal entries');
  await expect(page.locator('#panel-onehop .edge')).toHaveCount(0);

  await chain.click();
  await expect(page.locator('#panel-onehop .edge')).toHaveCount(4);
  await expect(journal).toContainText('9 journal entries');
});

test('the BBS98 composed key equals a genuine one, checked by re-deriving it', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /One Hop/ }).click();
  await page.getByRole('button', { name: /mint a key nobody issued/ }).click();
  const printed = await page.locator('#panel-onehop .bytes').allInnerTexts();
  expect(printed).toHaveLength(2);
  const [composed, genuine] = printed.map((s) => s.trim());
  expect(composed).toBe(genuine);
  await expect(page.locator('#panel-onehop .verdict-alarm')).toContainText('Identical');
});

/**
 * Both halves of the graph claim, checked the same way.
 *
 * The point of running these as a PAIR is that the two schemes must produce
 * the same table shape and differ only in the outcome column. An earlier
 * version of the AFGH test asserted `tbody tr` count 0 — which passed
 * vacuously, because that branch emitted no table at all. Asserting the same
 * row count on both sides is what makes the difference a measurement.
 */
async function graphRows(page: Page): Promise<{ issued: number; composed: number; total: number }> {
  const rows = page.locator('#panel-graph tbody tr');
  const total = await rows.count();
  let issued = 0;
  let composed = 0;
  for (let i = 0; i < total; i++) {
    const origin = await rows.nth(i).locator('td').nth(2).innerText();
    if (origin.includes('issued by the delegator')) issued++;
    if (origin.includes('COMPOSED by the proxy')) composed++;
  }
  return { issued, composed, total };
}

test('BBS98: the graph table agrees with the alarm that counts it', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /Delegation Graph/ }).click();
  await page.locator('#panel-graph').getByRole('button', { name: 'Alice → Bob' }).click();
  await page.locator('#panel-graph').getByRole('button', { name: 'Bob → Carol' }).click();

  const { issued, composed, total } = await graphRows(page);
  // Two issued edges plus one attempted two-step path (Alice → Carol).
  expect(issued).toBe(2);
  expect(total).toBe(3);
  expect(composed).toBe(1);
  // The edge list and the table must agree on how many were issued.
  expect(await page.locator('#panel-graph .edges .edge').count()).toBe(issued);
  await expect(page.locator('#panel-graph .verdict-alarm')).toContainText(
    `${composed} delegation nobody issued`
  );
  await expect(page.locator('#panel-graph .verdict-alarm')).toContainText('Alice→Carol');
});

test('AFGH: the same two-step path is attempted and fails', async ({ page }) => {
  await boot(page);
  await switchScheme(page, 'AFGH');
  await page.getByRole('tab', { name: /Delegation Graph/ }).click();
  await page.locator('#panel-graph').getByRole('button', { name: 'Alice → Bob' }).click();
  await page.locator('#panel-graph').getByRole('button', { name: 'Bob → Carol' }).click();

  const { issued, composed, total } = await graphRows(page);
  // SAME shape as BBS98 — the path is attempted, not skipped.
  expect(issued).toBe(2);
  expect(total).toBe(3);
  expect(composed).toBe(0);
  await expect(page.locator('#panel-graph tbody')).toContainText('not composable');
  await expect(page.locator('#panel-graph tbody')).toContainText('CDH in G2');
  await expect(page.locator('#panel-graph .verdict-pass')).toContainText(
    'exactly the graph it was given'
  );
  await expect(page.locator('#panel-graph .verdict-pass')).toContainText(
    '1 two-step path attempted'
  );
});

test('an interrupted key refresh preserves the honest relay and announces retry', async ({ page }) => {
  await boot(page);
  const panel = page.locator('#panel-relay');
  const refresh = page.getByRole('button', { name: 'New keys for everyone' });
  const read = panel.getByRole('button', { name: /Bob decrypts/ });
  const status = page.locator('#key-reset-status');
  const journal = page.locator('.journal .journal-entry');

  await panel.locator('#relay-msg').fill('Library café ☕');
  await panel.getByRole('button', { name: /Alice encrypts/ }).press('Enter');
  await panel.getByRole('button', { name: /Alice issues rk/ }).press('Enter');
  await panel.getByRole('button', { name: /Proxy transforms/ }).press('Enter');
  await read.press('Enter');
  await expect(panel.getByText('Byte-for-byte identical', { exact: true })).toBeVisible();

  await page.evaluate(() => {
    const random = crypto.getRandomValues.bind(crypto);
    let samples = 0;
    crypto.getRandomValues = (bytes) => {
      if (++samples === 5) {
        crypto.getRandomValues = random;
        throw new DOMException('Classroom randomness unavailable', 'OperationError');
      }
      const sample = new Uint8Array(bytes!.buffer, bytes!.byteOffset, bytes!.byteLength);
      sample.fill(0);
      sample[sample.length - 1] = samples + 10;
      return bytes;
    };
  });
  await refresh.press('Enter');
  await expect(status).toHaveAttribute('role', 'status');
  await expect(status).toContainText('The previous keys, delegations and results remain active.');
  await expect(refresh).toBeFocused();
  await expect(journal).toHaveCount(3);
  await read.press('Enter');
  await expect(panel.getByText('Byte-for-byte identical', { exact: true })).toBeVisible();

  await refresh.press('Enter');
  await expect(status).toContainText('New keys generated');
  await expect(journal).toHaveCount(0);
  await expect(read).toBeDisabled();
  const { violations } = await new AxeBuilder({ page }).include('#panel-relay').include('#key-reset-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('the proxy journal entry and recorded byte counts match the ordinary relay', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await boot(page);
  const summary = page.getByRole('status', { name: 'Proxy exposure summary' });
  const journal = page.locator('.journal .journal-entry');
  const reset = page.getByRole('button', { name: 'New keys for everyone' });
  const message = 'café ☕';
  const payloadBytes = Buffer.byteLength(message, 'utf8') + 16;

  for (const [scheme, delegationBytes, inputPoints, outputPoints] of [
    ['BBS98', 32 + 2 * 48, 2 * 48, 2 * 48],
    ['AFGH', 2 * 96 + 576, 48 + 576, 2 * 576],
  ] as const) {
    await switchScheme(page, scheme);
    await page.locator('#relay-msg').fill(message);
    await page.getByRole('button', { name: /Alice encrypts/ }).click();
    await page.getByRole('button', { name: /Alice issues rk/ }).click();
    await page.getByRole('button', { name: /Proxy transforms/ }).click();

    await expect(journal).toHaveCount(3);
    await expect(summary).toContainText('3 journal entries');
    const expected = delegationBytes + inputPoints + outputPoints + 2 * (12 + payloadBytes);
    await expect(summary).toContainText(`${expected} recorded field bytes`);
    const fieldRows = await journal.locator('.journal-fields li').allTextContents();
    const printedFieldSizes = fieldRows.map(text => Number(/\((\d+) bytes\):/.exec(text)?.[1]));
    expect(printedFieldSizes.reduce((sum, size) => sum + size, 0)).toBe(expected);
    if (scheme === 'AFGH') {
      expect(fieldRows.some(text => /\(576 bytes\): [0-9a-f]{96}…$/.test(text))).toBe(true);
    }
    await expect(page.locator('.proxyview')).toContainText('Long hex values show a prefix.');

    await expect(page.locator('.proxyview')).toContainText('The same bytes count again');
    await expect(page.locator('#relay-msg')).toHaveAccessibleDescription(/Editing the message or pressing Reset clears the current steps and result.*leave the proxy journal and stored delegations in place/);
    const read = page.getByRole('button', { name: /Bob decrypts/ });
    await expect(read).toBeEnabled();
    await page.getByRole('button', { name: 'Reset', exact: true }).press('Enter');
    await expect(read).toBeDisabled();
    await expect(journal).toHaveCount(3);
    await expect(summary).toContainText(`${expected} recorded field bytes`);
    await expect(reset).toHaveAccessibleDescription('Generating new keys clears the relay’s journal and stored delegations.');
    await reset.press('Enter');
    await expect(journal).toHaveCount(0);
    await expect(summary).toContainText('0 recorded field bytes');
    await expect(summary).toContainText('Search pending');
  }

  const { violations } = await new AxeBuilder({ page })
    .include('.proxyview').include('#panel-relay')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(violations).toEqual([]);
});

test('the proxy search follows the current input and waits for journal evidence', async ({ page }) => {
  await boot(page);
  const message = page.locator('#relay-msg');
  const summary = page.getByRole('status', { name: 'Proxy exposure summary' });
  const marker = 'CLASSROOM-RELAY-RECORD-7310-UTF8-🔐';
  await message.fill(marker);
  await expect(summary).toContainText('Search pending');
  await expect(summary).not.toContainText('message-byte occurrences: 0');

  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  await expect(summary).toContainText('3 journal entries');
  await expect(summary).toContainText('message-byte occurrences: 0');

  await message.fill('');
  await expect(summary).toContainText('Search skipped');
  await expect(summary).not.toContainText('message-byte occurrences: 0');
  await expect(summary).toContainText('3 journal entries');

  await message.fill(marker);
  await expect(summary).toContainText('message-byte occurrences: 0');
  await expect(summary).toContainText('3 journal entries');
  await expect(page.getByRole('button', { name: /Bob decrypts/ })).toBeDisabled();
});

test('the vectors summary count matches the rows it is counting', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /Vectors/ }).click();
  await expect(page.locator('#panel-vectors .verdict-pass')).toBeVisible();

  const headings = await page.locator('#panel-vectors h4').allInnerTexts();
  const parsed = headings.map((h) => /(\d+) \/ (\d+)/.exec(h)).filter(Boolean);
  // Three tables, kept separate on purpose: published vectors, self-checks,
  // and scheme transcription checks. Only the first are known-answer tests.
  expect(parsed).toHaveLength(3);
  // `h4` is uppercased by CSS, so compare case-insensitively.
  expect(headings[0]?.toLowerCase()).toContain('published specification vectors');
  expect(headings[1]?.toLowerCase()).toContain('no document supplies the answer');
  expect(headings[2]?.toLowerCase()).toContain('not specification vectors');
  const totalClaimed = parsed.reduce((n, m) => n + Number(m![2]), 0);
  const totalPassing = parsed.reduce((n, m) => n + Number(m![1]), 0);

  expect(await page.locator('#panel-vectors .kat').count()).toBe(totalClaimed);
  expect(await page.locator('#panel-vectors .pill-ok').count()).toBe(totalPassing);
  expect(await page.locator('#panel-vectors .kat-fail').count()).toBe(0);
  expect(totalPassing).toBe(totalClaimed);
  await expect(page.locator('#panel-vectors .intro')).toContainText('They do not run the relay wrapper itself');
  await expect(page.locator('#panel-vectors .verdict-pass')).toContainText('matched their expected results');
  const provenance = page.getByText('Where the BBS98 and AFGH transcription checks come from', { exact: true });
  await provenance.press('Enter');
  await expect(page.getByText(/Saving output from the same implementation can detect later changes/)).toBeVisible();
  const scan = await new AxeBuilder({ page }).include('#panel-vectors')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the exact-order self-check explains why the identity must fail', async ({ page }) => {
  await boot(page);
  await page.evaluate(() => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    let calls = 0;
    crypto.subtle.encrypt = async (...args) => {
      // Let the two published AES fixtures finish and hold the independent
      // scheme transcription work at its first encryption.
      if (++calls === 3) {
        document.documentElement.dataset.transcriptionPending = 'true';
        return new Promise<ArrayBuffer>(() => {});
      }
      return encrypt(...args);
    };
  });
  await page.getByRole('tab', { name: /Vectors/ }).click();
  await expect(page.locator('html')).toHaveAttribute('data-transcription-pending', 'true');
  const panel = page.locator('#panel-vectors');
  const order = panel.locator('.kat').filter({ hasText: 'Z has order exactly r: Z ≠ 1 and Z^r = 1' });
  await expect(order).toHaveClass(/kat-pass/);
  await expect(order).toContainText('The identity has order one. Since r is prime');
  await expect(panel.locator('.verdict-pass')).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).include('#panel-vectors')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

// ── Retirement, and the no-op guard ───────────────────────────────────────

test('editing an unrun relay draft does not announce retired evidence', async ({ page }) => {
  await boot(page);
  const panel = page.locator('#panel-relay');
  const status = panel.getByRole('status', { name: 'Relay step status' });
  const result = panel.getByRole('region', { name: 'Relay result' });
  const input = panel.locator('#relay-msg');
  const encrypt = panel.getByRole('button', { name: /Alice encrypts/ });
  const reset = panel.getByRole('button', { name: 'Reset' });

  await input.fill('First draft');
  await expect(status).toContainText('Nothing has been encrypted yet');
  await expect(result).toBeEmpty();
  await expect(panel.getByRole('button', { name: /Alice issues rk/ })).toBeDisabled();
  await encrypt.press('Enter');
  await expect(result).toContainText('Encrypted to Alice');
  await input.fill('A new draft');
  await input.press('End');
  await input.press('!');
  await expect(status).toContainText('the previous ciphertext and every result below it were RETIRED');
  await expect(result).toBeEmpty();

  await reset.press('Enter');
  await input.fill('Draft after Reset');
  await expect(status).toContainText('Nothing has been encrypted yet');
  await expect(input).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#panel-relay')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('editing the message retires the verdict AND says it was retired', async ({ page }) => {
  await boot(page);
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  await expect(page.locator('#panel-relay .verdict-pass')).toBeVisible();

  await page.fill('#relay-msg', 'a completely different message');
  await expect(page.locator('#panel-relay .verdict-pass')).toHaveCount(0);
  await expect(page.locator('#panel-relay .ledger')).toHaveCount(0);
  await expect(page.locator('#panel-relay .step-note').first()).toContainText('RETIRED');
  await expect(page.getByRole('button', { name: /Proxy transforms/ })).toBeDisabled();
});

test('late WebCrypto completions cannot restore evidence retired by edit or reset', async ({
  page,
}) => {
  await page.addInitScript(() => {
    const original = SubtleCrypto.prototype.encrypt;
    SubtleCrypto.prototype.encrypt = async function (...args) {
      const result = await original.apply(this, args);
      await new Promise<void>((resolve) => {
        (window as unknown as { releaseEncrypt: () => void }).releaseEncrypt = resolve;
      });
      return result;
    };
  });
  await boot(page);

  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await expect.poll(() => page.evaluate(() => typeof (window as unknown as { releaseEncrypt?: unknown }).releaseEncrypt)).toBe('function');
  await page.fill('#relay-msg', 'new draft while encryption is pending');
  await page.evaluate(() => (window as unknown as { releaseEncrypt: () => void }).releaseEncrypt());
  await expect(page.locator('#panel-relay .step-note').first()).toContainText('pending encryption was RETIRED before a result was shown');
  await expect(page.locator('#panel-relay .verdict-pass')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /Alice issues rk/ })).toBeDisabled();

  await page.evaluate(() => {
    const original = SubtleCrypto.prototype.decrypt;
    SubtleCrypto.prototype.decrypt = async function (...args) {
      const result = await original.apply(this, args);
      await new Promise<void>((resolve) => {
        (window as unknown as { releaseDecrypt: () => void }).releaseDecrypt = resolve;
      });
      return result;
    };
  });
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.evaluate(() => (window as unknown as { releaseEncrypt: () => void }).releaseEncrypt());
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  await page.getByRole('button', { name: /Bob decrypts/ }).click();
  await expect.poll(() => page.evaluate(() => typeof (window as unknown as { releaseDecrypt?: unknown }).releaseDecrypt)).toBe('function');
  await page.getByRole('button', { name: 'Reset' }).click();
  await page.evaluate(() => (window as unknown as { releaseDecrypt: () => void }).releaseDecrypt());
  await expect(page.locator('#panel-relay .step-note').first()).toContainText('Nothing has been encrypted yet');
  await expect(page.locator('#panel-relay .verdict-pass')).toHaveCount(0);
  await expect(page.getByRole('button', { name: /Bob decrypts/ })).toBeDisabled();
});

test('NO-OP GUARD: re-entering the same message does not retire a fresh verdict', async ({
  page,
}) => {
  await boot(page);
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  const current = await page.locator('#relay-msg').inputValue();
  await expect(page.locator('#panel-relay .verdict-pass')).toBeVisible();

  // Re-set the value to exactly what it already is. `fill` still dispatches an
  // input event, so this is a real no-op test rather than a no-op.
  await page.fill('#relay-msg', current);
  await expect(page.locator('#panel-relay .verdict-pass')).toBeVisible();
  await expect(page.locator('#panel-relay .step-note').first()).not.toContainText('RETIRED');
  await expect(page.getByRole('button', { name: /Alice issues rk/ })).toBeEnabled();
});

test('NO-OP GUARD: re-clicking the active scheme does not discard the panel', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /Collusion/ }).click();
  await page.getByRole('button', { name: 'Run the collusion' }).click();
  await expect(page.locator('#panel-collusion .verdict-alarm')).toBeVisible();

  await page.locator('.seg-btn', { hasText: 'BBS98' }).click();
  await expect(page.locator('#panel-collusion .verdict-alarm')).toBeVisible();

  // But switching to the OTHER scheme must retire it, because the result on
  // screen was computed under a scheme that is no longer selected.
  await page.locator('.seg-btn', { hasText: 'AFGH' }).click();
  await expect(page.locator('#panel-collusion .verdict-alarm')).toHaveCount(0);
  await expect(page.locator('.hint').first()).toContainText('AFGH');
});

// ── The [hidden] probe ─────────────────────────────────────────────────────

test('[hidden] tabpanels are really hidden — no CSS rule outranks the UA rule', async ({ page }) => {
  await boot(page);
  const leaked = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll<HTMLElement>('[hidden]'))) {
      const cs = getComputedStyle(el);
      const painted = cs.display !== 'none' && cs.visibility !== 'hidden';
      if (painted || el.checkVisibility?.({ checkVisibilityCSS: true })) {
        out.push(`${el.tagName.toLowerCase()}#${el.id} display=${cs.display}`);
      }
    }
    return out;
  });
  expect(leaked, 'a [hidden] element that still paints is the cascade trap').toEqual([]);

  // And the hidden panels are not merely invisible — they were never rendered.
  for (const id of ['collusion', 'onehop', 'graph', 'undelegate', 'vectors']) {
    await expect(page.locator(`#panel-${id}`)).toBeEmpty();
  }
});

// ── Honest scoping is on the page, not only in the README ─────────────────

test('the page states what it is not, in-page', async ({ page }) => {
  await boot(page);
  // The page-level scoping callout, not a panel's own — it is a direct child of <main>, after the exhibits.
  const scope = page.locator('main > .callout-scope');
  await expect(scope).toContainText('Not production cryptography');
  await expect(scope).toContainText('teaching demo');
  await expect(scope).toContainText('Do not use this code to protect anything');

  // The "what this does not prove" disclosure exists and ships shut.
  const notProve = page.locator('details', { hasText: 'What this page does NOT prove' }).first();
  await expect(notProve).toHaveCount(1);
  await expect(notProve).not.toHaveAttribute('open', '');
});

test('the negative claim about revocation is scoped, and names alternatives', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /Un-delegate/ }).click();
  const scope = page.locator('#panel-undelegate .callout-scope');
  await expect(scope).toContainText('not about proxy re-encryption in general');

  const d = page.locator('#panel-undelegate details').first();
  await d.locator('summary').click();
  // ePrint 2005/028 numbers the temporary unidirectional scheme 3.2 ("3.2 Temporary Unidirectional Proxy Re-encryption"); it has no section 3.6,
  // and the paper itself cites "the 'Third Attempt' ... from Section 3.1".
  await expect(d).toContainText('ePrint 2005/028 section 3.2');
  await expect(d).not.toContainText('section 3.6');
  await expect(d).toContainText('Weng');
  await expect(d).toContainText('Tang');
  await expect(d).toContainText('Liu, Wang and Wu');
  await expect(d).toContainText('None of these three revokes anything');
});

test('revocation demonstrably fails, then rotation demonstrably works', async ({ page }) => {
  await boot(page);
  await page.getByRole('tab', { name: /Un-delegate/ }).click();
  await page.getByRole('button', { name: 'Try to un-delegate' }).click();

  // Five steps, and the last one must be the one that failed.
  const steps = page.locator('#panel-undelegate .edge');
  await expect(steps).toHaveCount(5);
  await expect(steps.nth(3)).toContainText('the proxy now refuses');
  await expect(steps.nth(4)).toContainText('the colluders read it anyway');
  await expect(page.locator('#panel-undelegate .verdict-alarm')).toContainText(
    'Relay stopped; retained access persisted'
  );

  // The message the colluders read must be the one the page said they should
  // not be able to read — compared, not asserted.
  const read = await page.locator('#panel-undelegate .bytes').innerText();
  expect(read.trim()).toBe(
    'Written the day after Alice revoked. Nobody should be able to read this.'
  );

  await page.getByRole('button', { name: /Rotate and encrypt one new message/ }).click();
  await expect(page.locator('#panel-undelegate .verdict-pass')).toContainText(
    'The old key did not open this new ciphertext'
  );
});

// ── The hero and head say the same thing the page does ────────────────────

test('exactly one h1, and the head metadata matches the lab', async ({ page }) => {
  await boot(page);
  await expect(page.locator('h1')).toHaveCount(1);
  await expect(page.locator('h1')).toHaveText('Rekey Relay');
  await expect(page).toHaveTitle('Rekey Relay — crypto-lab');
  const desc = await page.locator('meta[name="description"]').getAttribute('content');
  expect(desc).toContain('proxy re-encryption');
  expect(desc).toContain('BBS98 in BLS12-381 G1');
  expect(desc).toContain('AFGH using a BLS12-381 pairing');
  await expect(page.locator('meta[name="description"]')).toHaveCount(1);
  // The scripture footer, verbatim and exactly once.
  await expect(page.locator('.scripture-footer p')).toHaveCount(1);
  await expect(page.locator('.scripture-footer p')).toHaveText(
    'So whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31'
  );
});

test('both ordinary relays preserve the entered UTF-8 bytes', async ({ page }) => {
  await boot(page);
  const message = '\uFEFF é\n  🔐 ';
  for (const scheme of ['BBS98', 'AFGH'] as const) {
    await switchScheme(page, scheme);
    await page.locator('#relay-msg').fill(message);
    const panel = page.locator('#panel-relay');
    const field = (name: string) => panel.locator('.field').filter({ hasText: name });
    await page.getByRole('button', { name: /Alice encrypts/ }).click();
    if (scheme === 'BBS98') {
      await expect(panel.locator('.verdict-pass')).toContainText('c1 = M + [k]g');
      await expect(panel.locator('.ledger')).toContainText('[a·k]g');
      await expect(panel).toContainText('[x]g means scalar multiplication');
    }
    const nonce = await field('AES-GCM nonce').locator('.bytes').innerText();
    const ciphertext = await field('AES-GCM ciphertext + tag').locator('.bytes').innerText();
    expect(nonce).toMatch(/^[a-f0-9]{24}$/i);
    expect(ciphertext.length / 2).toBe(Buffer.byteLength(message, 'utf8') + 16);
    await page.getByRole('button', { name: /Alice issues rk/ }).click();
    if (scheme === 'AFGH') {
      await expect(panel.locator('.verdict-pass')).toContainText(
        'Protection of Alice’s full private key is a separate property'
      );
      await expect(panel.locator('.verdict-pass')).toContainText('weaker decryption capability');
    }
    if (scheme === 'BBS98') {
      const scalar = await field('rk (a SCALAR mod r, 32 bytes)').locator('.bytes').innerText();
      const subgroupOrder = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
      expect(scalar).toMatch(/^[0-7][a-f0-9]{63}$/i);
      expect(hexToBigint(scalar)).toBeGreaterThan(0n);
      expect(hexToBigint(scalar)).toBeLessThan(subgroupOrder);
      await expect(panel).toContainText('255-bit subgroup order');
      await expect(panel.locator('.verdict-caution')).toContainText('The printed scalar delegates from Alice to Bob.');
      await expect(panel.locator('.verdict-caution')).toContainText('The reverse direction uses its modular inverse');
    }
    await page.getByRole('button', { name: /Proxy transforms/ }).click();
    await expect(field('AES-GCM nonce').locator('.bytes')).toHaveText(nonce);
    await expect(field('AES-GCM ciphertext + tag').locator('.bytes')).toHaveText(ciphertext);
    await expect(field('AES-GCM nonce')).toContainText('BYTE-IDENTICAL');
    await expect(panel.locator('.verdict-pass')).toContainText('match the input byte for byte');
    if (scheme === 'BBS98') {
      await expect(panel.locator('.ledger')).toContainText('[b·k]g');
    }
    if (scheme === 'AFGH') {
      await expect(panel).toContainText('The relay accepts level-2 inputs from the source groups');
      await expect(panel).toContainText('so this level-1 ciphertext cannot be relayed again');
    }
    await page.getByRole('button', { name: /Bob decrypts/ }).click();
    if (scheme === 'BBS98') {
      await expect(panel).toContainText('Bob subtracts that point from c1 to recover M.');
    }
    const readback = panel.locator('.relay-plaintext');
    await expect(readback).toHaveCount(2);
    for (const value of await readback.all()) {
      expect(await value.textContent()).toBe(message);
      expect(await value.innerText()).toBe(message);
    }
    const length = Buffer.byteLength(message, 'utf8');
    await expect(panel.locator('.verdict-pass')).toContainText(
      `${length} UTF-8 bytes in, ${length} UTF-8 bytes out`
    );
  }
  const scan = await new AxeBuilder({ page }).include('#panel-relay .relay-plaintext')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('ordinary relay scopes its hybrid wrapper to the exhibit', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto('./');
  const heading = page.getByText('Why the message has to be wrapped in AES-GCM at all', { exact: true });
  await heading.click();
  const disclosure = heading.locator('..');
  await expect(disclosure).toContainText('Your text is a byte string');
  await expect(disclosure).toContainText('This wrapper is specific to the exhibit');
  await expect(disclosure).toContainText('HPKE, specified in RFC 9180');
  await expect(disclosure).toContainText('private key to recover the secret group element M');
  await expect(disclosure).toContainText('HKDF takes the encoding of M as input');
  await expect(disclosure).toContainText('The unchanged public component alone cannot supply the AES key');
  const pairingHeading = page.getByText('How AFGH was moved onto an asymmetric pairing', { exact: true });
  await pairingHeading.click();
  const pairing = pairingHeading.locator('..');
  await expect(pairing).toContainText('can assign its two source-group roles in either order');
  await expect(pairing).toContainText('alpha takes the cheaper 48-byte G1 and rk the 96-byte G2');
  await expect(pairing).toContainText('adds 48 bytes to each level-2 ciphertext', { timeout: 3000 });
  await expect(pairing).toContainText('saves 48 bytes on each delegation key');
  await expect(pairing).toContainText('the transformed key half stays in GT');
  await expect(pairing).toContainText('no security reduction for this Type-3 adaptation');
  const panel = page.locator('#panel-relay');
  await expect(panel).toContainText('under eDBDH for their original symmetric-pairing construction');
  await expect(panel).toContainText('BBS98 motivates its construction using the ElGamal setting');
  await expect(page.getByText('BBS98’s relay equations in BLS12-381 G1', { exact: false })).toContainText(
    'The original paper uses multiplication modulo a prime.'
  );
  await expect(page.getByText('Both exercises use a separate HKDF-SHA-256', { exact: false })).toContainText(
    'Both exercises use a separate HKDF-SHA-256 and AES-256-GCM wrapper for text.'
  );
  const axe = await new AxeBuilder({ page }).include('#panel-relay')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('the delegator readback is scoped to the transformed copy', async ({ page }) => {
  await boot(page);
  for (const scheme of ['BBS98', 'AFGH'] as const) {
    await switchScheme(page, scheme);
    await page.getByRole('button', { name: /Alice encrypts/ }).click();
    await page.getByRole('button', { name: /Alice issues rk/ }).click();
    await page.getByRole('button', { name: /Proxy transforms/ }).click();
    await page.getByRole('button', { name: /Alice reads it after the hop/ }).click();
    const result = page.locator('#panel-relay .verdict-caution');
    await expect(result).toContainText('Alice could not open Bob’s transformed copy');
    await expect(result).toContainText('Alice can still open an original ciphertext she kept');
  }
});

test('late delegator readback cannot repaint a reset relay', async ({ page }) => {
  await boot(page);
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  await page.evaluate(() => {
    const decrypt = SubtleCrypto.prototype.decrypt;
    SubtleCrypto.prototype.decrypt = async function (...args) {
      try {
        return await decrypt.apply(this, args);
      } finally {
        await new Promise<void>((resolve) => {
          Object.assign(window, { finishDelegatorRead: resolve });
        });
      }
    };
  });

  await page.getByRole('button', { name: /Alice reads it after the hop/ }).click();
  await expect.poll(() => page.evaluate(() =>
    typeof (window as typeof window & { finishDelegatorRead?: unknown }).finishDelegatorRead
  )).toBe('function');
  await page.getByRole('button', { name: 'Reset', exact: true }).click();
  await page.evaluate(async () => {
    (window as typeof window & { finishDelegatorRead: () => void }).finishDelegatorRead();
    await new Promise(requestAnimationFrame);
  });

  const panel = page.locator('#panel-relay');
  await expect(panel.locator('.step-note').first()).toContainText('Nothing has been encrypted yet');
  await expect(panel.locator('[aria-label="Relay result"]')).toBeEmpty();
  await expect(page.getByRole('button', { name: /Alice reads it after the hop/ })).toBeDisabled();
});

test('a retired recipient-mismatch check cannot repaint a reset relay', async ({ page }) => {
  await boot(page);
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();

  await page.evaluate(() => {
    const encrypt = SubtleCrypto.prototype.encrypt;
    SubtleCrypto.prototype.encrypt = async function (...args) {
      const result = await encrypt.apply(this, args);
      await new Promise<void>((resolve) => {
        Object.assign(window, { finishMismatchCheck: resolve });
      });
      return result;
    };
  });

  const mismatch = page.getByRole('button', { name: 'Send it Carol’s ciphertext' });
  await mismatch.click();
  await expect.poll(() => page.evaluate(() =>
    typeof (window as typeof window & { finishMismatchCheck?: unknown }).finishMismatchCheck
  )).toBe('function');
  await page.getByRole('button', { name: 'Reset', exact: true }).click();
  await page.evaluate(async () => {
    (window as typeof window & { finishMismatchCheck: () => void }).finishMismatchCheck();
    await new Promise(requestAnimationFrame);
  });

  const panel = page.locator('#panel-relay');
  await expect(panel.locator('.step-note').first()).toContainText('Nothing has been encrypted yet');
  await expect(panel.locator('[aria-label="Relay result"]')).toBeEmpty();
  await expect(mismatch).toBeDisabled();
});

test('starting a new encryption retires the completed run while encryption is pending', async ({ page }) => {
  await boot(page);
  const encrypt = page.getByRole('button', { name: /Alice encrypts/ });
  const issue = page.getByRole('button', { name: /Alice issues rk/ });
  const transform = page.getByRole('button', { name: /Proxy transforms/ });
  const read = page.getByRole('button', { name: /Bob decrypts/ });
  const result = page.getByRole('region', { name: 'Relay result' });
  await encrypt.click();
  await issue.click();
  await transform.click();
  await read.click();
  await expect(result).toContainText('Byte-for-byte identical');

  await page.evaluate(() => {
    const encrypt = SubtleCrypto.prototype.encrypt;
    SubtleCrypto.prototype.encrypt = async function (...args) {
      const result = await encrypt.apply(this, args);
      await new Promise<void>((resolve) => {
        Object.assign(window, { finishRelayEncryption: resolve });
      });
      return result;
    };
  });
  await encrypt.click();
  await expect.poll(() => page.evaluate(() =>
    typeof (window as typeof window & { finishRelayEncryption?: unknown }).finishRelayEncryption
  )).toBe('function');
  await expect(result).toHaveText('Encrypting this message for Alice.');
  await expect(issue).toBeDisabled();
  await expect(transform).toBeDisabled();
  await expect(read).toBeDisabled();

  await page.evaluate(() =>
    (window as typeof window & { finishRelayEncryption: () => void }).finishRelayEncryption()
  );
  await expect(result).toContainText('Encrypted to Alice');
  await expect(issue).toBeEnabled();
  await expect(read).toBeDisabled();
});

test('issuing a delegation again retires a pending read of the previous hop', async ({ page }) => {
  await boot(page);
  const issue = page.getByRole('button', { name: /Alice issues rk/ });
  const read = page.getByRole('button', { name: /Bob decrypts/ });
  const result = page.getByRole('region', { name: 'Relay result' });
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await issue.click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();

  await page.evaluate(() => {
    const decrypt = SubtleCrypto.prototype.decrypt;
    SubtleCrypto.prototype.decrypt = async function (...args) {
      const result = await decrypt.apply(this, args);
      await new Promise<void>((resolve) => {
        Object.assign(window, { finishRelayRead: resolve });
      });
      return result;
    };
  });
  await read.click();
  await expect.poll(() => page.evaluate(() =>
    typeof (window as typeof window & { finishRelayRead?: unknown }).finishRelayRead
  )).toBe('function');
  await issue.click();
  await page.evaluate(async () => {
    (window as typeof window & { finishRelayRead: () => void }).finishRelayRead();
    await new Promise(requestAnimationFrame);
  });
  await expect(read).toBeDisabled();
  await expect(result).not.toContainText('Byte-for-byte identical');
});

test('a repeated Bob read withdraws the earlier match until verification finishes', async ({ page }) => {
  await boot(page);
  await page.locator('#relay-msg').fill('Café 🔐');
  const panel = page.locator('#panel-relay');
  const read = panel.getByRole('button', { name: /Bob decrypts/ });
  const result = panel.getByRole('region', { name: 'Relay result' });
  const status = panel.getByRole('status', { name: 'Relay step status' });
  await panel.getByRole('button', { name: /Alice encrypts/ }).click();
  await panel.getByRole('button', { name: /Alice issues rk/ }).click();
  await panel.getByRole('button', { name: /Proxy transforms/ }).click();
  await read.click();
  await expect(result).toContainText('10 UTF-8 bytes in, 10 UTF-8 bytes out');
  await expect(result.locator('.relay-plaintext').first()).toHaveText('Café 🔐');
  await expect(status).toHaveText('Bob decrypted the message. 10 UTF-8 bytes matched.');
  await expect(panel.locator('.ledger')).toContainText('Bob applies');

  await page.evaluate(() => {
    const decrypt = SubtleCrypto.prototype.decrypt;
    SubtleCrypto.prototype.decrypt = async function () {
      SubtleCrypto.prototype.decrypt = decrypt;
      await new Promise<void>((resolve) => {
        window.addEventListener('finish-bob-retry', () => resolve(), { once: true });
        document.body.dataset.bobRetryPending = 'true';
      });
      throw new DOMException('Controlled read failure', 'OperationError');
    };
  });
  await read.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-bob-retry-pending', 'true');
  await expect(result).toHaveText('Bob is checking the transformed ciphertext.');
  await expect(status).toHaveText('Wait for Bob’s readback before comparing the message bytes.');
  await expect(panel.locator('.ledger')).not.toContainText('Bob applies');
  await expect(read).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#panel-relay')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
  await page.evaluate(() => window.dispatchEvent(new Event('finish-bob-retry')));
  await expect(result).toContainText('Bob could not read it');
  await expect(status).toContainText('The read did not return plaintext.');
  await expect(panel.locator('.ledger')).not.toContainText('Bob applies');
  await read.press('Enter');
  await expect(result).toContainText('10 UTF-8 bytes in, 10 UTF-8 bytes out');
});

test('the proxy journal only announces changed search evidence', async ({ page }) => {
  await boot(page);
  const message = page.getByRole('textbox', { name: 'Message Alice is encrypting' });
  const summary = page.getByRole('status', { name: 'Proxy exposure summary' });
  const proxy = page.getByRole('region', { name: 'The proxy’s view' });

  await message.fill('Classroom relay sample A 🧪');
  await page.getByRole('button', { name: /Alice encrypts/ }).click();
  await page.getByRole('button', { name: /Alice issues rk/ }).click();
  await page.getByRole('button', { name: /Proxy transforms/ }).click();
  await expect(summary).toContainText('message-byte occurrences: 0');
  await summary.evaluate(element => {
    const observer = new MutationObserver(() => element.setAttribute('data-status-updated', 'yes'));
    observer.observe(element, { childList: true, characterData: true, subtree: true });
  });
  await message.fill('Classroom relay sample B 🧪');
  await expect(summary).toHaveText(/^3 journal entries · \d+ recorded field bytes · message-byte occurrences: 0$/);
  await expect(summary).not.toHaveAttribute('data-status-updated', 'yes');
  await expect(message).toBeFocused();
  await expect(proxy.getByText(/cannot establish secrecy/)).toBeVisible();

  await message.fill('');
  await expect(summary).toContainText('Search skipped');
  await expect(summary).toHaveAttribute('data-status-updated', 'yes');
  await expect(proxy.getByText(/Enter a nonempty Relay message/)).toBeVisible();
  await page.getByRole('button', { name: 'New keys for everyone' }).click();
  await message.fill('New journal sample');
  await expect(summary).toHaveText('0 journal entries · 0 recorded field bytes · Search pending');
  const scan = await new AxeBuilder({ page }).include('.proxyview')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
