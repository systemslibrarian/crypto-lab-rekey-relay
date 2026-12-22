import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import * as afgh from '../src/crypto/afgh';
import * as bbs98 from '../src/crypto/bbs98';
import {
  bytesToHex,
  divScalar,
  g1,
  g1ToBytes,
  g2,
  g2ToBytes,
  hexToBytes,
  invScalar,
  mulScalar,
  ORDER,
  scalarToBytes,
} from '../src/crypto/group';
import {
  PUBLIC_LIMIT,
  POINT_BYTES,
  SCALAR_BYTES,
  afghInfo,
  bbs98Info,
  createRekeyCollusionChallenge,
  evaluateAfgh,
  evaluateBbs98,
  explainAfgh,
  explainBbs98,
  newAfghCast,
  newBbs98Cast,
  randomMail,
  readAnswer,
  scaleG2,
  type AfghCast,
  type Bbs98Cast,
} from '../src/challenge/rekey-collusion';

/** Values computed with py_ecc 8.0.0 and Python integers; see `computed_with` in the file. */
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/rekey-collusion.json', import.meta.url), 'utf8'),
) as {
  order_hex: string;
  g1_generator: string;
  g1_double: string;
  g2_generator: string;
  g2_double: string;
  bbs98: Record<'alice_key' | 'bob_key' | 'rekey' | 'alice_public_key' | 'alice_key_plus_order' | 'inverse_of_alice_key' | 'bob_key_times_rekey', string>;
  afgh: Record<'alice_a1' | 'alice_a2' | 'bob_b1' | 'bob_b2' | 'rekey' | 'weak_key' | 'rekey_scaled_by_b2' | 'bob_acceptance_point' | 'inverse_of_b2', string>;
  g2_invalid: Record<'off_subgroup' | 'not_on_curve' | 'x_not_below_p' | 'identity', string>;
};

const big = (hex: string): bigint => BigInt(`0x${hex}`);
const bytes = hexToBytes;

const fixtureBbs98 = (): Bbs98Cast => ({
  alice: bbs98.keypairFromScalar('Alice', big(fixture.bbs98.alice_key)),
  bob: bbs98.keypairFromScalar('Bob', big(fixture.bbs98.bob_key)),
});
const fixtureAfgh = (): AfghCast => ({
  alice: afgh.keypairFromScalars('Alice', big(fixture.afgh.alice_a1), big(fixture.afgh.alice_a2)),
  bob: afgh.keypairFromScalars('Bob', big(fixture.afgh.bob_b1), big(fixture.afgh.bob_b2)),
});

type Info = { rekey: Uint8Array; bob_key: Uint8Array; order: Uint8Array };
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info!(null) as unknown as Info;

/** The two attacks as a student writes them, with the lab's own scalar arithmetic. */
const divide = (given: Info): Uint8Array => scalarToBytes(divScalar(big(bytesToHex(given.bob_key)), big(bytesToHex(given.rekey))));
const multiply = (given: Info): Uint8Array => scalarToBytes(mulScalar(big(bytesToHex(given.bob_key)), big(bytesToHex(given.rekey))));
const weakKey = async (game: StudentGame<Uint8Array>, given: Info, strip = true): Promise<Uint8Array> => {
  const b2 = big(bytesToHex(given.bob_key));
  return await game.oracles.scale_g2!([given.rekey, scalarToBytes(strip ? invScalar(b2) : b2)]) as unknown as Uint8Array;
};

describe('Rekey Relay collusion Challenge', () => {
  it('pins the call limit, the answer sizes and what info() discloses in each exercise', async () => {
    expect([PUBLIC_LIMIT, SCALAR_BYTES, POINT_BYTES]).toEqual([16, 32, 96]);
    const one = await info(createRekeyCollusionChallenge('bbs98-collusion', { bbs98: fixtureBbs98() }));
    expect(Object.keys(one).sort()).toEqual(['bob_key', 'order', 'rekey']);
    expect([bytesToHex(one.rekey), bytesToHex(one.bob_key), bytesToHex(one.order)])
      .toEqual([fixture.bbs98.rekey, fixture.bbs98.bob_key, fixture.order_hex]);
    const two = await info(createRekeyCollusionChallenge('afgh-collusion', { afgh: fixtureAfgh() }));
    expect(Object.keys(two).sort()).toEqual(['bob_key', 'order', 'rekey']);
    expect([bytesToHex(two.rekey), bytesToHex(two.bob_key), bytesToHex(two.order)])
      .toEqual([fixture.afgh.rekey, fixture.afgh.bob_b2, fixture.order_hex]);
    // Alice's secrets are never handed out.
    const handedOut = [one, two].flatMap((given) => Object.values(given).map(bytesToHex)).join(' ');
    for (const secret of [fixture.bbs98.alice_key, fixture.afgh.alice_a1, fixture.afgh.alice_a2, fixture.afgh.weak_key]) {
      expect(handedOut).not.toContain(secret);
    }
  });

  it('reproduces the py_ecc values and the published generator encodings', async () => {
    expect(bytesToHex(g1ToBytes(g1))).toBe(fixture.g1_generator);
    expect(bytesToHex(g1ToBytes(g1.double()))).toBe(fixture.g1_double);
    expect(bytesToHex(g2ToBytes(g2))).toBe(fixture.g2_generator);
    expect(bytesToHex(g2ToBytes(g2.double()))).toBe(fixture.g2_double);
    expect(ORDER).toBe(big(fixture.order_hex));
    const cast = fixtureBbs98();
    expect(bytesToHex(g1ToBytes(cast.alice.pk))).toBe(fixture.bbs98.alice_public_key);
    expect(bytesToHex(bbs98Info(cast).rekey)).toBe(fixture.bbs98.rekey);
    expect(bytesToHex(afghInfo(fixtureAfgh()).rekey)).toBe(fixture.afgh.rekey);
    expect(bytesToHex(g2ToBytes(fixtureAfgh().bob.Ga2))).toBe(fixture.afgh.bob_acceptance_point);
    expect(bytesToHex(scaleG2([bytes(fixture.afgh.rekey), bytes(fixture.afgh.inverse_of_b2)]))).toBe(fixture.afgh.weak_key);
    expect(bytesToHex(scaleG2([bytes(fixture.afgh.rekey), bytes(fixture.afgh.bob_b2)]))).toBe(fixture.afgh.rekey_scaled_by_b2);
    expect(bytesToHex(scaleG2([bytes(fixture.g2_generator), scalarToBytes(2n)]))).toBe(fixture.g2_double);
    for (const name of ['off_subgroup', 'not_on_curve', 'x_not_below_p', 'identity'] as const) {
      expect(() => scaleG2([bytes(fixture.g2_invalid[name]), scalarToBytes(2n)]), name).toThrow(/not a point of G2/);
    }
  });

  it('is won by the division under BBS98 in fresh games, and never by the product', async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createRekeyCollusionChallenge('bbs98-collusion');
      const won = await game.finish(game.parseResult(divide(await info(game))));
      expect(won).toMatchObject({ won: true, title: 'Alice’s private key recovered' });

      const control = createRekeyCollusionChallenge('bbs98-collusion');
      const lost = await control.finish(control.parseResult(multiply(await info(control))));
      expect(lost).toMatchObject({ won: false, title: 'Alice’s private mail stayed closed' });
    }
  });

  it('under AFGH the weak key opens only the level-2 copy in fresh games', async () => {
    const game = createRekeyCollusionChallenge('afgh-collusion');
    const given = await info(game);
    const weak = await weakKey(game, given);
    expect(await game.finish(game.parseResult(weak))).toMatchObject({ won: false, title: 'Only the level-2 copy opened' });

    const control = createRekeyCollusionChallenge('afgh-collusion');
    const scaled = await weakKey(control, await info(control), false);
    expect(await control.finish(control.parseResult(scaled))).toMatchObject({ won: false, title: 'Neither copy opened' });

    // The rule can be won: Alice's own a1 opens her private mail.
    const cast = fixtureAfgh();
    const known = createRekeyCollusionChallenge('afgh-collusion', { afgh: cast });
    expect(await known.finish(known.parseResult(scalarToBytes(cast.alice.a1))))
      .toMatchObject({ won: true, title: 'Alice’s private mail opened' });
  });

  it('draws new keys and new mail for every game', async () => {
    const [first, second] = [newBbs98Cast(), newBbs98Cast()];
    expect(first.alice.sk).not.toBe(second.alice.sk);
    expect(first.bob.sk).not.toBe(second.bob.sk);
    const [one, two] = [newAfghCast(), newAfghCast()];
    expect(one.alice.a1).not.toBe(two.alice.a1);
    expect(one.bob.a2).not.toBe(two.bob.a2);
    expect(one.alice.a1).not.toBe(one.alice.a2);
    // A key recovered in one game is worthless in the next.
    expect((await evaluateBbs98(scalarToBytes(first.alice.sk), second)).won).toBe(false);
    // The mail text is new in every evaluation; the lab's encrypt adds new k, M and IV.
    expect(randomMail('mail')).not.toBe(randomMail('mail'));
    expect(randomMail('mail')).toMatch(/^mail [0-9a-f]{16}$/);
  });

  it('needs a BBS98 key in range that opens the mail, each on its own', async () => {
    const cast = fixtureBbs98();
    const conditions = async (hex: string): Promise<unknown> => {
      const { inRange, opensMail, won } = await evaluateBbs98(bytes(hex), cast);
      return { inRange, opensMail, won };
    };
    expect(await conditions(fixture.bbs98.alice_key)).toEqual({ inRange: true, opensMail: true, won: true });
    expect(await conditions(fixture.bbs98.alice_key_plus_order)).toEqual({ inRange: false, opensMail: true, won: false });
    expect(await conditions('00'.repeat(32))).toEqual({ inRange: false, opensMail: false, won: false });
    expect(await conditions(fixture.order_hex)).toEqual({ inRange: false, opensMail: false, won: false });
    for (const wrong of [fixture.bbs98.bob_key, fixture.bbs98.rekey, fixture.bbs98.bob_key_times_rekey, fixture.bbs98.inverse_of_alice_key]) {
      expect(await conditions(wrong)).toEqual({ inRange: true, opensMail: false, won: false });
    }
  });

  it('needs an AFGH key that is usable and opens the level-1 mail, each on its own', async () => {
    const cast = fixtureAfgh();
    const conditions = async (hex: string): Promise<unknown> => {
      const { answerKind, usable, opensLevel2, opensLevel1, won } = await evaluateAfgh(bytes(hex), cast);
      return { answerKind, usable, opensLevel2, opensLevel1, won };
    };
    const scalar = { answerKind: 'scalar', usable: true, opensLevel2: true, opensLevel1: true, won: true };
    expect(await conditions(fixture.afgh.alice_a1)).toEqual(scalar);
    const plusOrder = scalarToBytes(0n);
    const value = big(fixture.afgh.alice_a1) + ORDER;
    for (let index = 31; index >= 0; index -= 1) plusOrder[index] = Number((value >> BigInt(8 * (31 - index))) & 0xffn);
    expect(await conditions(bytesToHex(plusOrder))).toEqual({ ...scalar, usable: false, won: false });
    expect(await conditions(fixture.afgh.bob_b2)).toEqual({ ...scalar, opensLevel2: false, opensLevel1: false, won: false });
    expect(await conditions('00'.repeat(32))).toEqual({ ...scalar, usable: false, opensLevel2: false, opensLevel1: false, won: false });
    const point = { answerKind: 'point', usable: true, opensLevel2: true, opensLevel1: false, won: false };
    expect(await conditions(fixture.afgh.weak_key)).toEqual(point);
    expect(await conditions(fixture.afgh.rekey)).toEqual({ ...point, opensLevel2: false });
    for (const name of ['off_subgroup', 'not_on_curve', 'x_not_below_p', 'identity'] as const) {
      expect(await conditions(fixture.g2_invalid[name]), name).toEqual({ ...point, usable: false, opensLevel2: false });
    }
  });

  it('names the first thing that went wrong in plain words', async () => {
    const one = fixtureBbs98();
    const say = async (hex: string): Promise<string> => {
      const { title, detail } = explainBbs98(await evaluateBbs98(bytes(hex), one), one);
      return `${title}: ${detail}`;
    };
    expect(await say(fixture.bbs98.alice_key)).toMatch(/^Alice’s private key recovered: .*published public key/);
    expect(await say('00'.repeat(32))).toMatch(/^Not a private key: .*Your value is 0\.$/);
    expect(await say(fixture.bbs98.alice_key_plus_order)).toMatch(/^Not a private key: .*r or more\. Reduce it mod r\.$/);
    expect(await say(fixture.bbs98.bob_key)).toMatch(/^Alice’s private mail stayed closed: .*Bob’s own key b\.$/);
    expect(await say(fixture.bbs98.rekey)).toMatch(/re-encryption key rk\.$/);
    expect(await say(fixture.bbs98.bob_key_times_rekey)).toMatch(/b × rk, a product/);
    expect(await say(fixture.bbs98.inverse_of_alice_key)).toMatch(/It is rk ÷ b\./);
    expect(await say('00'.repeat(31) + '05')).toMatch(/returned\.$/);

    const two = fixtureAfgh();
    const tell = async (hex: string): Promise<string> => {
      const { title, detail } = explainAfgh(await evaluateAfgh(bytes(hex), two));
      return `${title}: ${detail}`;
    };
    expect(await tell(fixture.afgh.alice_a1)).toMatch(/^Alice’s private mail opened: .*master secret a1/);
    expect(await tell('00'.repeat(32))).toMatch(/^Not a scalar from 1 to r − 1: /);
    expect(await tell(fixture.g2_invalid.identity)).toMatch(/^Not a usable point of G2: .*other than the identity/);
    expect(await tell(fixture.afgh.weak_key)).toMatch(/^Only the level-2 copy opened: .*weak key g2\^a1.*no pairing takes a GT element/);
    expect(await tell(fixture.afgh.rekey)).toMatch(/^Neither copy opened: This point is in G2/);
    expect(await tell(fixture.afgh.bob_b2)).toMatch(/^Neither copy opened: This scalar/);
  });

  it('stops the game on a wrong answer type, a wrong call or too many calls', async () => {
    const game = createRekeyCollusionChallenge('bbs98-collusion', { bbs98: fixtureBbs98() });
    const key = bytes(fixture.bbs98.alice_key);
    expect(game.parseResult(key)).toBe(key);
    expect(() => game.parseResult(7)).toThrow(/a\.to_bytes\(32, "big"\).*returned a number/);
    expect(() => game.parseResult('ab')).toThrow(/returned text/);
    expect(() => game.parseResult([1, 2])).toThrow(/returned a list/);
    expect(() => game.parseResult(new Uint8Array(96))).toThrow(/returned 96 bytes/);
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/returned 31 bytes/);
    const other = createRekeyCollusionChallenge('afgh-collusion', { afgh: fixtureAfgh() });
    expect(other.parseResult(new Uint8Array(96)).length).toBe(96);
    expect(other.parseResult(new Uint8Array(32)).length).toBe(32);
    expect(() => other.parseResult(new Uint8Array(48))).toThrow(/32 bytes for a scalar or 96 bytes.*returned 48 bytes/);
    expect(readAnswer(key, 'afgh-collusion')).toBe(key);

    await expect(game.oracles.info!('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info!(null)).rejects.toThrow(/ended/);
    // oracle.info([1]) arrives as a list with one item: also an argument.
    const listed = createRekeyCollusionChallenge('bbs98-collusion', { bbs98: fixtureBbs98() });
    await expect(listed.oracles.info!([1])).rejects.toThrow(/nothing between the parentheses/);
    // oracle.info() arrives as an empty list and is fine.
    await expect(createRekeyCollusionChallenge('bbs98-collusion').oracles.info!([])).resolves.toHaveProperty('rekey');
    expect(game.oracles.scale_g2).toBeUndefined();

    const rk = bytes(fixture.afgh.rekey);
    const two = scalarToBytes(2n);
    const refusals: [unknown, RegExp][] = [
      [rk, /two values/],
      [[rk, two, two], /two values/],
      [[rk.subarray(1), two], /point must be 96 bytes/],
      [[Array.from(rk), two], /point must be 96 bytes/],
      [[rk, two.subarray(1)], /scalar must be 32 bytes/],
      [[rk, 2], /scalar must be 32 bytes/],
      [[bytes(fixture.g2_invalid.off_subgroup), two], /not a point of G2/],
      [[bytes(fixture.g2_invalid.identity), two], /not a point of G2/],
      [[rk, new Uint8Array(32)], /from 1 to r − 1/],
      [[rk, bytes(fixture.order_hex)], /from 1 to r − 1/],
    ];
    for (const [argument, says] of refusals) {
      const fresh = createRekeyCollusionChallenge('afgh-collusion', { afgh: fixtureAfgh() });
      await expect(fresh.oracles.scale_g2!(argument)).rejects.toThrow(says);
      await expect(fresh.oracles.info!(null)).rejects.toThrow(/ended/);
    }

    const busy = createRekeyCollusionChallenge('afgh-collusion', { afgh: fixtureAfgh() });
    for (let call = 0; call < PUBLIC_LIMIT / 2; call += 1) {
      await busy.oracles.info!(null);
      await busy.oracles.scale_g2!([rk, two]);
    }
    await expect(busy.oracles.info!(null)).rejects.toThrow(/at most 16 calls/);
  });

  it('records each condition with the result', async () => {
    const game = createRekeyCollusionChallenge('bbs98-collusion', { bbs98: fixtureBbs98() });
    const outcome = await game.finish(game.parseResult(bytes(fixture.bbs98.alice_key)));
    expect(outcome.record).toEqual({
      exercise: 'bbs98-collusion',
      returned_key: fixture.bbs98.alice_key,
      in_range: true,
      opens_private_mail: true,
      matches_public_key: true,
    });
    const wrong = createRekeyCollusionChallenge('bbs98-collusion', { bbs98: fixtureBbs98() });
    expect((await wrong.finish(wrong.parseResult(bytes(fixture.bbs98.bob_key)))).record)
      .toMatchObject({ in_range: true, opens_private_mail: false, matches_public_key: false });

    const other = createRekeyCollusionChallenge('afgh-collusion', { afgh: fixtureAfgh() });
    const weak = await other.finish(other.parseResult(bytes(fixture.afgh.weak_key)));
    expect(weak.record).toEqual({
      exercise: 'afgh-collusion',
      returned_key: fixture.afgh.weak_key,
      answer_kind: 'point',
      usable: true,
      opens_level2_copy: true,
      opens_level1_mail: false,
    });
  });
});
