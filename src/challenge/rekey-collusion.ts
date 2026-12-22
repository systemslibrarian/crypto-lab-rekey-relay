/**
 * Challenge game: the proxy and Bob pool what they hold and try to recover Alice's secret.
 *
 * Two exercises, the same task under the lab's two schemes.
 *
 *  - bbs98-collusion. The proxy holds rk = b · a⁻¹ mod r and Bob holds b. The program returns
 *    a scalar. It wins when that scalar, used as a BBS98 private key, opens private mail that
 *    Alice receives after the program has returned, and is written the lab's way (1 to r − 1).
 *  - afgh-collusion. The proxy holds rk = g2^(a1 · b2) and Bob holds b2. The same pooling gives
 *    only the weak key g2^a1. The program returns a scalar (tried as a1) or a G2 point (tried
 *    as the weak key). It wins only if its key opens Alice's level-1 private mail. The weak key
 *    opens her level-2 copy and not that mail, so this exercise measures the improved scheme.
 *
 * Every game draws new keys with the lab's own keygen and encrypts new mail with the lab's own
 * encrypt functions. The answers are judged with the lab's real decrypt functions.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type KitMethod,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import * as afgh from '../crypto/afgh';
import * as bbs98 from '../crypto/bbs98';
import {
  bytesToHex,
  bytesToScalar,
  divScalar,
  g2FromBytes,
  g2ToBytes,
  isValidScalar,
  mulScalar,
  ORDER,
  scalarToBytes,
  type G2Point,
} from '../crypto/group';
import type { AfghKeyPair, Bbs98KeyPair } from '../crypto/types';

export type CollusionExercise = 'bbs98-collusion' | 'afgh-collusion';
export const EXERCISES: readonly CollusionExercise[] = ['bbs98-collusion', 'afgh-collusion'];

/** info() and scale_g2() are free; together they may be called this often in one game. */
export const PUBLIC_LIMIT = 16;
/** A scalar travels as 32 bytes, most significant byte first (the lab's `scalarToBytes`). */
export const SCALAR_BYTES = 32;
/** A G2 point travels in its 96-byte compressed encoding (the lab's `g2ToBytes`). */
export const POINT_BYTES = 96;

export interface Bbs98Cast {
  readonly alice: Bbs98KeyPair;
  readonly bob: Bbs98KeyPair;
}

export interface AfghCast {
  readonly alice: AfghKeyPair;
  readonly bob: AfghKeyPair;
}

/** New BBS98 keys for Alice and Bob, from the lab's own keygen. */
export function newBbs98Cast(): Bbs98Cast {
  return { alice: bbs98.keygen('Alice'), bob: bbs98.keygen('Bob') };
}

/** New AFGH keys for Alice and Bob, from the lab's own keygen. */
export function newAfghCast(): AfghCast {
  return { alice: afgh.keygen('Alice'), bob: afgh.keygen('Bob') };
}

/** What oracle.info() returns in each exercise: the proxy's key, Bob's key and the order r. */
export function bbs98Info(cast: Bbs98Cast): { rekey: Uint8Array; bob_key: Uint8Array; order: Uint8Array } {
  const rk = bbs98.rekeygen(cast.alice, cast.bob);
  return { rekey: scalarToBytes(rk.value), bob_key: scalarToBytes(cast.bob.sk), order: orderBytes() };
}

export function afghInfo(cast: AfghCast): { rekey: Uint8Array; bob_key: Uint8Array; order: Uint8Array } {
  const rk = afgh.rekeygen(cast.alice, afgh.publicKey(cast.bob));
  return { rekey: g2ToBytes(rk.value), bob_key: scalarToBytes(cast.bob.a2), order: orderBytes() };
}

function orderBytes(): Uint8Array {
  // scalarToBytes reduces mod r, so r itself is written out by hand.
  const out = new Uint8Array(SCALAR_BYTES);
  let value = ORDER;
  for (let index = SCALAR_BYTES - 1; index >= 0; index -= 1) {
    out[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return out;
}

/** The text of new mail: a label and 8 random bytes, so every game checks a new message. */
export function randomMail(label: string): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(8));
  return `${label} ${bytesToHex(bytes)}`;
}

const reduce = (value: bigint): bigint => ((value % ORDER) + ORDER) % ORDER;

// ── Exercise 1: BBS98 ───────────────────────────────────────────────────────

export interface Bbs98Evaluation {
  /** The answer is a scalar from 1 to r − 1, the way the lab writes a private key. */
  readonly inRange: boolean;
  /** Used as a private key, the answer opened Alice's private mail (the lab's bbs98.decrypt). */
  readonly opensMail: boolean;
  /** [answer]·g is Alice's published public key. Recorded, not a condition. */
  readonly matchesPublicKey: boolean;
  readonly won: boolean;
  readonly value: bigint;
}

/** Encrypt new mail to Alice, then try the answer as her private key. */
export async function evaluateBbs98(answer: Uint8Array, cast: Bbs98Cast): Promise<Bbs98Evaluation> {
  const value = bytesToScalar(answer);
  const inRange = isValidScalar(value);
  const text = randomMail('Alice’s private mail');
  const mail = await bbs98.encrypt(cast.alice, text);
  // decrypt reduces the key mod r, so the key is tried as that residue; 0 has no inverse.
  const residue = reduce(value);
  const yourKey = residue === 0n ? null : bbs98.keypairFromScalar('your key', residue);
  const opensMail = yourKey !== null && (await bbs98.decrypt(yourKey, mail)) === text;
  const matchesPublicKey = yourKey !== null && yourKey.pk.equals(cast.alice.pk);
  return { inRange, opensMail, matchesPublicKey, won: inRange && opensMail, value };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainBbs98(
  result: Bbs98Evaluation,
  cast: Bbs98Cast,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Alice’s private key recovered',
      detail: 'Your scalar opened the private mail that Alice received after your program returned, and your scalar times g is her published public key.',
    };
  }
  if (!result.inRange) {
    return {
      title: 'Not a private key',
      detail: `A BBS98 private key is a scalar from 1 to r − 1, written as 32 bytes with the most significant byte first. ${result.value === 0n ? 'Your value is 0.' : 'Your value is r or more. Reduce it mod r.'}`,
    };
  }
  const rk = bbs98.rekeygen(cast.alice, cast.bob).value;
  const b = cast.bob.sk;
  const known: [bigint, string][] = [
    [b, ' It is Bob’s own key b.'],
    [rk, ' It is the re-encryption key rk.'],
    [mulScalar(b, rk), ' It is b × rk, a product. The proxy key is rk = b ÷ a.'],
    [divScalar(rk, b), ' It is rk ÷ b. Check which way round rk is built: rk = b ÷ a.'],
  ];
  const hint = known.find(([candidate]) => candidate === result.value)?.[1] ?? '';
  return {
    title: 'Alice’s private mail stayed closed',
    detail: `This scalar is not Alice’s private key a, so it did not open the mail she received after your program returned.${hint}`,
  };
}

// ── Exercise 2: AFGH ────────────────────────────────────────────────────────

export interface AfghEvaluation {
  /** 'scalar' for 32 bytes (tried as a1), 'point' for 96 bytes (tried as the weak key). */
  readonly answerKind: 'scalar' | 'point';
  /** A scalar from 1 to r − 1, or a point of G2 other than the identity. */
  readonly usable: boolean;
  /** The key opened Alice's level-2 copy (the kind the proxy can relay to Bob). */
  readonly opensLevel2: boolean;
  /** The key opened Alice's level-1 private mail. */
  readonly opensLevel1: boolean;
  readonly won: boolean;
}

/** Encrypt a new level-2 copy and new level-1 mail to Alice, then try the answer on both. */
export async function evaluateAfgh(answer: Uint8Array, cast: AfghCast): Promise<AfghEvaluation> {
  const alice = afgh.publicKey(cast.alice);
  const copyText = randomMail('Alice’s stored copy');
  const mailText = randomMail('Alice’s private mail');
  const copy = await afgh.encryptLevel2(alice, copyText);
  const mail = await afgh.encryptLevel1(alice, mailText, 1);

  if (answer.length === SCALAR_BYTES) {
    const value = bytesToScalar(answer);
    const usable = isValidScalar(value);
    const residue = reduce(value);
    let opensLevel2 = false;
    let opensLevel1 = false;
    if (residue !== 0n) {
      const asMaster = afgh.keypairFromScalars('your key', residue, residue);
      const level2 = await afgh.decrypt(asMaster, copy, 2);
      opensLevel2 = level2.ok && level2.value === copyText;
      opensLevel1 = (await afgh.attemptLevel1WithScalar(mail, residue)) === mailText;
    }
    return { answerKind: 'scalar', usable, opensLevel2, opensLevel1, won: usable && opensLevel1 };
  }

  let point: G2Point | null = null;
  try {
    const decoded = g2FromBytes(answer);
    if (!decoded.is0()) point = decoded;
  } catch {
    point = null;
  }
  const opensLevel2 = point !== null && (await afgh.decryptWithWeakKey(point, copy)) === copyText;
  // Nothing in the lab applies a G2 point to a level-1 ciphertext: its alpha is in GT, and
  // no pairing takes a GT element. A point opens level-1 mail in no game.
  const opensLevel1 = false;
  return { answerKind: 'point', usable: point !== null, opensLevel2, opensLevel1, won: point !== null && opensLevel1 };
}

export function explainAfgh(result: AfghEvaluation): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Alice’s private mail opened',
      detail: 'Your scalar is Alice’s master secret a1. It opened her level-1 private mail.',
    };
  }
  if (!result.usable) {
    return result.answerKind === 'scalar'
      ? {
          title: 'Not a scalar from 1 to r − 1',
          detail: 'A 32-byte answer is a scalar, most significant byte first, with a value from 1 to r − 1. The game tries it as Alice’s master secret a1.',
        }
      : {
          title: 'Not a usable point of G2',
          detail: 'A 96-byte answer must be the compressed encoding of a point of G2 other than the identity, in the same form as the rekey value from info().',
        };
  }
  if (result.opensLevel2) {
    return {
      title: 'Only the level-2 copy opened',
      detail: 'Your key is the weak key g2^a1. It opened Alice’s level-2 copy, which Bob could already read through the proxy. Her level-1 private mail stayed closed: its first part is in GT, and no pairing takes a GT element. That mail needs the scalar a1, and getting a1 from g2^a1 is a discrete logarithm.',
    };
  }
  return {
    title: 'Neither copy opened',
    detail: result.answerKind === 'scalar'
      ? 'This scalar is not Alice’s master secret a1, so it opened neither her level-2 copy nor her level-1 private mail.'
      : 'This point is in G2, but it is not the weak key g2^a1, so it opened neither Alice’s level-2 copy nor her level-1 private mail.',
  };
}

// ── Reading the answer and the oracle calls ─────────────────────────────────

/** The answer must be bytes of an allowed length. Anything else ends the game as an error. */
export function readAnswer(raw: unknown, exercise: CollusionExercise): Uint8Array {
  const wanted = exercise === 'bbs98-collusion'
    ? 'Alice’s private key as 32 bytes, most significant byte first, for example a.to_bytes(32, "big")'
    : 'a key as bytes: 32 bytes for a scalar or 96 bytes for a compressed G2 point';
  if (!(raw instanceof Uint8Array)) {
    throw new Error(`recover(oracle) must return ${wanted}, but it returned ${typeof raw === 'number' ? 'a number' : typeof raw === 'string' ? 'text' : Array.isArray(raw) ? 'a list' : 'something else'}.`);
  }
  const lengths = exercise === 'bbs98-collusion' ? [SCALAR_BYTES] : [SCALAR_BYTES, POINT_BYTES];
  if (!lengths.includes(raw.length)) {
    throw new Error(`recover(oracle) must return ${wanted}, but it returned ${raw.length} bytes.`);
  }
  return raw;
}

function noArgument(argument: unknown): void {
  const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
  if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
}

/** oracle.scale_g2(point, scalar): [scalar]point with the lab's own G2 arithmetic. */
export function scaleG2(argument: unknown): Uint8Array {
  if (!Array.isArray(argument) || argument.length !== 2) {
    throw new Error('Call oracle.scale_g2(point, scalar) with two values: a 96-byte G2 point and a 32-byte scalar.');
  }
  const [pointBytes, scalarBytes] = argument as unknown[];
  if (!(pointBytes instanceof Uint8Array) || pointBytes.length !== POINT_BYTES) {
    throw new Error('oracle.scale_g2: the point must be 96 bytes, the compressed encoding of a G2 point.');
  }
  if (!(scalarBytes instanceof Uint8Array) || scalarBytes.length !== SCALAR_BYTES) {
    throw new Error('oracle.scale_g2: the scalar must be 32 bytes, most significant byte first.');
  }
  let point: G2Point | null = null;
  try {
    point = g2FromBytes(pointBytes);
  } catch {
    point = null;
  }
  if (point === null || point.is0()) {
    throw new Error('oracle.scale_g2: these 96 bytes are not a point of G2 other than the identity.');
  }
  const scalar = bytesToScalar(scalarBytes);
  if (!isValidScalar(scalar)) throw new Error('oracle.scale_g2: the scalar must be from 1 to r − 1.');
  return g2ToBytes(point.multiply(scalar));
}

export interface RekeyCollusionOptions {
  /** Fixed BBS98 keys for tests. Real games always draw new keys. */
  readonly bbs98?: Bbs98Cast;
  /** Fixed AFGH keys for tests. Real games always draw new keys. */
  readonly afgh?: AfghCast;
}

/** One fresh game for the browser Challenge. */
export function createRekeyCollusionChallenge(
  exercise: CollusionExercise,
  options: RekeyCollusionOptions = {},
): StudentGame<Uint8Array> {
  const bbs98Cast = exercise === 'bbs98-collusion' ? options.bbs98 ?? newBbs98Cast() : null;
  const afghCast = exercise === 'afgh-collusion' ? options.afgh ?? newAfghCast() : null;
  const info = bbs98Cast ? bbs98Info(bbs98Cast) : afghInfo(afghCast!);
  const methods: Record<string, KitMethod> = {
    info: { counted: false, run(argument: unknown): WireValue { noArgument(argument); return info; } },
  };
  // Python has no curve arithmetic, so only the AFGH game multiplies G2 points for the program.
  if (afghCast) methods.scale_g2 = { counted: false, run: scaleG2 };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: PUBLIC_LIMIT,
    methods,
    parseResult: (raw) => readAnswer(raw, exercise),
    async judge(answer: Uint8Array): Promise<KitJudgement> {
      if (bbs98Cast) {
        const result = await evaluateBbs98(answer, bbs98Cast);
        return {
          won: result.won,
          ...explainBbs98(result, bbs98Cast),
          record: {
            exercise,
            returned_key: bytesToHex(answer),
            in_range: result.inRange,
            opens_private_mail: result.opensMail,
            matches_public_key: result.matchesPublicKey,
          },
        };
      }
      const result = await evaluateAfgh(answer, afghCast!);
      return {
        won: result.won,
        ...explainAfgh(result),
        record: {
          exercise,
          returned_key: bytesToHex(answer),
          answer_kind: result.answerKind,
          usable: result.usable,
          opens_level2_copy: result.opensLevel2,
          opens_level1_mail: result.opensLevel1,
        },
      };
    },
  });
}
