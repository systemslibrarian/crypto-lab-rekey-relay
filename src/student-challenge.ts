import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import afghSolution from '../python/solutions/afgh_collusion.py?raw';
import bbs98Solution from '../python/solutions/bbs98_collusion.py?raw';
import afghStarter from '../python/starters/afgh_collusion.py?raw';
import bbs98Starter from '../python/starters/bbs98_collusion.py?raw';
import { PUBLIC_LIMIT, createRekeyCollusionChallenge } from './challenge/rekey-collusion';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(32); }';

const BBS98_API =
  'def recover(oracle) -> bytes. oracle.info() takes no arguments. It returns a dictionary with three values of 32 bytes each: "rekey" (rk), "bob_key" (Bob’s private key b) and "order" (the prime r). Read each one with int.from_bytes(value, "big").';
const AFGH_API =
  'def recover(oracle) -> bytes. oracle.info() takes no arguments. It returns "rekey" (rk, a G2 point of 96 bytes), "bob_key" (Bob’s secret b2, 32 bytes) and "order" (the prime r, 32 bytes). oracle.scale_g2(point, scalar) returns the 96-byte G2 point multiplied by a 32-byte scalar from 1 to r − 1.';

export const bbs98Collusion: StudentExercise<Uint8Array> = {
  id: 'bbs98-collusion',
  label: 'BBS98: recover Alice’s key',
  description:
    'In BBS98 the re-encryption key is a number, rk = b · a⁻¹ mod r. The proxy holds it, and Bob holds his own private key b.',
  inputHint:
    'Return Alice’s private key a as 32 bytes, most significant byte first: a.to_bytes(32, "big"). The value must be from 1 to r − 1.',
  apiHint: BBS98_API,
  metric: {
    kind: 'recovery',
    explanation:
      'Success is the share of fresh games in which your 32 bytes are a private key from 1 to r − 1 that opens the private mail Alice received after your program returned. The result is about this lab’s BBS98 relay in the group G1 of BLS12-381, and about nothing else.',
  },
  card: {
    construction:
      'BBS98 in the group G1 of BLS12-381. Alice’s private key is a number a, and Bob’s is a number b, both from 1 to r − 1, where r is a public prime. To let the proxy change her ciphertexts into ciphertexts for Bob, Alice and Bob make the re-encryption key rk = b · a⁻¹ mod r.',
    game:
      'Your program is the proxy and Bob working together. It receives rk, b and the prime r. After it returns, Alice receives new mail encrypted to her own public key. Return a key that opens that mail.',
    budget: `info() is free, and you may call it up to ${PUBLIC_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide how often the proxy and Bob together can read Alice’s private mail: never, sometimes or always.',
    links: [{ href: 'https://doi.org/10.1007/BFb0054122', label: 'Blaze, Bleumer and Strauss, EUROCRYPT 1998: the BBS98 scheme' }],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: bbs98Starter, apiHint: BBS98_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: bbs98Solution,
    title: 'Divide Bob’s key by the proxy’s key',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'rk is a plain number mod r, and r is a public prime, so anyone can invert rk. Then b · rk⁻¹ = b · a · b⁻¹ = a: Bob’s part cancels and Alice’s private key is left. There is no search and no weak assumption, only one modular division. AFGH avoids this, because its re-encryption key is a point of G2 and not a number. The second exercise measures what the same pooling gives there.',
  },
  createGame: () => createRekeyCollusionChallenge('bbs98-collusion'),
};

export const afghCollusion: StudentExercise<Uint8Array> = {
  id: 'afgh-collusion',
  label: 'AFGH: the same pooling',
  description:
    'In AFGH the re-encryption key is a point of the group G2, rk = g2^(a1 · b2). The proxy holds it, and Bob holds his secret b2. Alice keeps two secrets, a1 and a2.',
  inputHint:
    'Return 32 bytes (a scalar, tried as Alice’s master secret a1) or 96 bytes (a compressed G2 point, tried as the weak key g2^a1). Write a scalar with the most significant byte first.',
  apiHint: AFGH_API,
  metric: {
    kind: 'recovery',
    explanation:
      'Success is the share of fresh games in which your key opens Alice’s level-1 private mail. The result of each game also says whether your key opened her level-2 copy. The result is about this lab’s AFGH relay on BLS12-381, and about nothing else.',
  },
  card: {
    construction:
      'AFGH, adapted to the BLS12-381 pairing. Alice’s master secret a1 is never handed out as a number: it appears only as an exponent, as in rk = g2^(a1 · b2). The proxy can re-encrypt level-2 ciphertexts and cannot touch level-1 ciphertexts. Only the number a1 opens Alice’s level-1 mail. Python has no curve arithmetic, so the oracle multiplies G2 points for you.',
    game:
      'Your program is the proxy and Bob working together. It receives rk, b2 and the prime r. After it returns, the game makes two new ciphertexts for Alice: a level-2 copy and level-1 private mail. Your key is tried on both. You win only if it opens the level-1 private mail.',
    budget: `info() and scale_g2() are free, and together you may call them up to ${PUBLIC_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide what the proxy and Bob can build from rk and b2 here, and which of Alice’s two ciphertexts it will open.',
    notes: ['This exercise measures AFGH, the improved scheme. The same pooling still gives the weak key g2^a1, but not the number a1. The worked program loses every game, and that measured 0% is the result to explain.'],
    links: [{ href: 'https://doi.org/10.1145/1127345.1127346', label: 'Ateniese, Fu, Green and Hohenberger, ACM TISSEC 2006: the AFGH schemes' }],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: afghStarter, apiHint: AFGH_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: afghSolution,
    title: 'Remove Bob’s part and keep the weak key',
    prediction: 'No game is won: 0% success. Every game ends with “Only the level-2 copy opened”.',
    explanation:
      'rk = g2^(a1 · b2) is a point, so there is nothing to divide. Bob can remove his own part by multiplying rk by b2⁻¹, which leaves the weak key g2^a1. It opens Alice’s level-2 copy, which Bob could already read through the proxy. It cannot open her level-1 mail: the first part of that mail is in GT, no pairing takes a GT element, and that mail needs the number a1. Getting a1 from g2^a1 is a discrete logarithm. In BBS98 the same pooling gives the private key itself.',
  },
  createGame: () => createRekeyCollusionChallenge('afgh-collusion'),
};

export function mountRekeyRelayChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [bbs98Collusion, afghCollusion],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Pool the proxy’s key with Bob’s key and try to recover Alice’s secret, first under BBS98 and then under AFGH.',
    intro:
      'The Collusion tab runs this pooling for you. Now you write it yourself in Python and measure how often it works. Your program plays the proxy and Bob together: it receives the re-encryption key and Bob’s own key, and it returns a key that should open Alice’s private mail. Under BBS98 you can reach that key, and under AFGH you measure what the same pooling cannot reach.',
    rules:
      `Every game makes new keys for Alice and Bob with the lab’s own key generation, and encrypts new mail to Alice after your program has returned. You win a game when your key opens Alice’s new private mail (in AFGH, her level-1 mail). A key written as a number must be from 1 to r − 1. info() and scale_g2() are free, at most ${PUBLIC_LIMIT} calls in one game. An exception, a wrong return type, a wrong call or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received from the oracle. Alice’s secrets and her mail are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down how often you think each exercise can be won.',
        'Run the BBS98 starter without changing it. It returns 0 and loses. Use the result to explain why 0 is not a private key.',
        'Write the BBS98 attack. Then multiply b by rk instead of dividing, and explain why that version loses.',
        'Run the worked AFGH program and read the result of one game. Say which of Alice’s two ciphertexts the weak key opened, which one it did not open, and why.',
        'In one sentence, say what kind of value each scheme uses as its re-encryption key, and what that means when the proxy and Bob work together.',
      ],
      handIn: 'Hand in your BBS98 program, the exported results of both exercises and your sentence from the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'rekey-relay-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'rekey-relay-challenge.json',
    onMount: (mounted) => {
      const download = mounted.querySelector('#student-python-kit');
      if (!download) return;
      const notice = document.createElement('p');
      notice.id = 'student-native-kit-notice';
      notice.className = 'field-hint';
      notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.';
      download.before(notice);
      mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
        const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? [];
        link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '));
      });
    },
  });
}
