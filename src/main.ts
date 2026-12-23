import './style.css';
import { button, callout, card, details, el, h3, kicker, p, replace } from './ui/dom';
import { renderCollusion } from './ui/collusion';
import { renderGraph } from './ui/graph';
import { Lab } from './ui/lab';
import { renderOneHop } from './ui/onehop';
import { renderProxyView } from './ui/proxyview';
import { renderRelay } from './ui/relay';
import { renderUndelegate } from './ui/undelegate';
import { renderVectors } from './ui/vectors';
import { mountRekeyRelayChallenge } from './student-challenge';
import type { Scheme } from './crypto/types';

/**
 * Page assembly.
 *
 * Panels render LAZILY, on first activation of their tab, and a scheme switch
 * discards every rendered panel so the next activation rebuilds against the new
 * scheme. That is deliberate rather than convenient: the scheme switch is this
 * lab's central control, and a panel that survived it would be showing BBS98
 * results under an AFGH heading.
 *
 * The proxy view is the exception — it is mounted once, outside the tab system,
 * and it accumulates. See `proxyview.ts` for why.
 */

const app = document.querySelector<HTMLDivElement>('#app');
if (!app) throw new Error('#app is missing from index.html');

const lab = new Lab();

interface TabDef {
  id: string;
  /** The exhibit's own short name, which is also the tab's accessible name. */
  title: string;
  render: (host: HTMLElement) => void;
}

const TABS: TabDef[] = [
  { id: 'relay', title: 'The Relay', render: (h) => renderRelay(lab, h) },
  { id: 'collusion', title: 'Collusion', render: (h) => renderCollusion(lab, h) },
  { id: 'onehop', title: 'One Hop', render: (h) => renderOneHop(lab, h) },
  { id: 'graph', title: 'Delegation Graph', render: (h) => renderGraph(lab, h) },
  { id: 'undelegate', title: 'Un-delegate', render: (h) => renderUndelegate(lab, h) },
  { id: 'vectors', title: 'Vectors', render: () => undefined },
  // The student Challenge is the last tab. It is mounted once and never drawn again, so a
  // program a student is writing survives a scheme switch and new keys.
  { id: 'challenge', title: 'Challenge', render: () => undefined },
];

/** Links that open the Challenge tab. The last two are older names from the catalog. */
const CHALLENGE_HASHES = ['#challenge', '#student-adversary', '#attack-challenge'];

// ── Hero ───────────────────────────────────────────────────────────────────

const hero = el('div', { class: 'cl-hero' }, [
  el('div', { class: 'cl-hero-main' }, [
    el('h1', { class: 'cl-hero-title', text: 'Rekey Relay' }),
    el('p', {
      class: 'cl-hero-sub',
      text: 'Proxy Re-Encryption · BBS98, EUROCRYPT 1998 · AFGH, NDSS 2005',
    }),
    el('p', {
      class: 'cl-hero-desc',
      text: 'Follow a relay that uses a delegation key to change who can open a ciphertext. Compare which encrypted fields change and how the two schemes differ if the relay and recipient collude.',
    }),
  ]),
  el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
    el('span', { class: 'cl-hero-why-label', text: 'WHY IT MATTERS' }),
    el('p', {
      class: 'cl-hero-why-text',
      text: 'Sharing encrypted files gives the relay a specific job. The construction determines what the relay learns on its own and what can happen if the relay and the recipient pool what they know.',
    }),
  ]),
]);
app.appendChild(hero);

const challengeLink = el('a', {
  href: '#challenge',
  text: '🎯 Challenge — write your own attack in Python and measure it →',
});
challengeLink.addEventListener('click', () => {
  // The hash may already be #challenge, in which case no hashchange follows.
  openChallenge();
});
app.appendChild(el('aside', { class: 'challenge-callout', 'aria-label': 'Student challenge' }, [challengeLink]));

// ── Plain-language on-ramp ─────────────────────────────────────────────────

const intro = card('intro');
intro.appendChild(kicker('Start here'));
intro.appendChild(h3('What is proxy re-encryption?'));
intro.appendChild(
  p(
    'Imagine a locked box in a warehouse. Only you have the key. Now you want a colleague to open it, without visiting the warehouse yourself and without giving the warehouse staff your key. Proxy re-encryption gives the staff a small tool that swaps the lock on the box for one your colleague’s key opens — and the tool cannot open the box itself.'
  )
);
intro.appendChild(
  p(
    'That tool is called a re-encryption key. This page runs the group operations in your browser. Its local relay records the encoded key and ciphertext fields it receives and produces. Then it shows you the catch, which is bigger than it looks: in the original 1998 scheme, the relay and your colleague can put their two values side by side and divide out your private key.'
  )
);
intro.appendChild(
  p(
    'You do not need to follow the algebra to get the point. Press the buttons; the numbers are there if you want them.'
  )
);
app.appendChild(intro);

// ── Scheme switch ──────────────────────────────────────────────────────────

const schemeButtons = new Map<Scheme, HTMLButtonElement>();

function schemeButton(scheme: Scheme, label: string): HTMLButtonElement {
  const b = button(
    label,
    () => {
      setScheme(scheme);
    },
    { class: 'seg-btn', 'aria-pressed': scheme === lab.scheme }
  );
  schemeButtons.set(scheme, b);
  return b;
}

const schemeNote = el('p', { class: 'hint' });
const keyResetStatus = el('p', { id: 'key-reset-status', class: 'hint', role: 'status' });

const switcher = card('card-tight');
switcher.id = 'scheme-switcher';
switcher.appendChild(
  el('div', { class: 'row' }, [
    el('span', { id: 'scheme-label', class: 'kicker', text: 'Scheme' }),
    el('div', { class: 'seg', role: 'group', 'aria-labelledby': 'scheme-label' }, [
      schemeButton('bbs98', 'BBS98 (1998)'),
      schemeButton('afgh', 'AFGH (2005)'),
    ]),
    button('New keys for everyone', () => {
      try {
        lab.regenerate();
      } catch {
        keyResetStatus.textContent =
          'Key generation did not finish. The previous keys, delegations and results remain active. Try New keys for everyone again.';
        return;
      }
      lab.proxyChanged();
      renderActive();
      keyResetStatus.textContent = 'New keys generated. The previous delegations, journal and results were cleared.';
    }, { 'aria-describedby': 'key-reset-scope' }),
  ])
);
switcher.appendChild(schemeNote);
switcher.appendChild(el('p', {
  id: 'scheme-scope',
  class: 'hint',
  text: 'This choice applies to the relay exhibits. Vectors checks both schemes, and Challenge has its own exercise selector.',
}));
switcher.appendChild(el('p', {
  id: 'key-reset-scope',
  class: 'hint',
  text: 'Generating new keys clears the relay’s journal and stored delegations.',
}));
switcher.appendChild(keyResetStatus);
app.appendChild(switcher);

// ── Exhibit strip (the tabs) ───────────────────────────────────────────────

const tablist = el('div', { class: 'exhibit-strip', role: 'tablist', 'aria-label': 'Rekey Relay exhibits' });
const panels = el('div');
const tabButtons = new Map<string, HTMLButtonElement>();
const panelHosts = new Map<string, HTMLDivElement>();
const rendered = new Set<string>();

for (const [index, tab] of TABS.entries()) {
  // The two-digit number is hidden from assistive technology, so each tab is named by its title alone.
  const b = el(
    'button',
    {
      type: 'button',
      class: 'tab-btn exhibit-strip-item',
      role: 'tab',
      id: `tab-${tab.id}`,
      'aria-selected': false,
      'aria-controls': `panel-${tab.id}`,
      tabindex: '-1',
    },
    [
      el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true', text: String(index + 1).padStart(2, '0') }),
      ` ${tab.title}`,
    ]
  );
  b.addEventListener('click', (event) => {
    setChallengeHash(tab.id === 'challenge');
    activate(tab.id);
    // A pointer click brings the panel's top to just under the sticky top bar (its
    // scroll-margin-top). Enter or Space on a focused tab (detail 0) leaves the page where it
    // is, so the focused tab stays in view; Tab then moves into the panel.
    if (event.detail > 0) panelHosts.get(tab.id)!.scrollIntoView({ block: 'start' });
  });
  tabButtons.set(tab.id, b);
  tablist.appendChild(b);
  b.addEventListener('keydown', (event) => {
    let next: number;
    switch (event.key) {
      case 'ArrowLeft': next = (index + TABS.length - 1) % TABS.length; break;
      case 'ArrowRight': next = (index + 1) % TABS.length; break;
      case 'Home': next = 0; break;
      case 'End': next = TABS.length - 1; break;
      default: return;
    }
    event.preventDefault();
    const nextTab = TABS[next]!.id;
    setTabStop(nextTab);
    tabButtons.get(nextTab)!.focus();
  });

  const host = el('div', {
    id: `panel-${tab.id}`,
    role: 'tabpanel',
    'aria-labelledby': `tab-${tab.id}`,
    tabindex: '0',
    hidden: true,
  });
  if (tab.id === 'challenge') host.appendChild(el('div', { id: 'challenge' }));
  panelHosts.set(tab.id, host);
  panels.appendChild(host);
}

tablist.addEventListener('focusout', (event) => {
  if (!(event.relatedTarget instanceof Node) || !tablist.contains(event.relatedTarget)) {
    setTabStop(activeId);
  }
});

app.appendChild(el('nav', { 'aria-label': 'Exhibit tabs' }, [tablist]));
const main = el('main', {}, [panels]);
app.appendChild(main);

// ── Persistent proxy view ──────────────────────────────────────────────────

renderProxyView(lab, main);

// ── Honest scoping, always visible, at the end of <main> ───────────────────
// Further reading, Related demos and the scripture footer follow <main> in index.html.

main.appendChild(
  callout(
    'scope',
    el('strong', { text: 'Not production cryptography. ' }),
    'This teaching demo uses BBS98’s relay equations in BLS12-381 G1. The original paper uses multiplication modulo a prime. AFGH’s original symmetric pairing is adapted here to an asymmetric one. Both exercises use a separate HKDF-SHA-256 and AES-256-GCM wrapper for text. Keys live in memory for one session. The exhibit has no proof of possession at key registration or chosen-ciphertext security guarantee. Do not use this code to protect anything.'
  )
);

main.appendChild(
  details(
    'What this page does NOT prove',
    p(
      'That a round trip works is a correctness demonstration, not a security proof. Nothing here rules out an attack this page does not run.'
    ),
    p(
      'That BBS98 falls to collusion is DEMONSTRATED here about as strongly as a page can manage: the recovered scalar is compared against the real one and, independently, its public key is recomputed and compared against the one Alice published. That is a demonstration on the keys in front of you, not a proof about the scheme. That AFGH does not fall the same way is demonstrated only for the specific attacks this page runs. The actual guarantee is AFGH’s master-secret-security theorem, which reduces recovery of the delegator’s secret to the discrete logarithm problem — a reduction no browser demo can reproduce.'
    ),
    p(
      'Neither paper claims security against chosen-ciphertext attack, and AFGH state explicitly that their guarantees apply only to "ciphertexts that were honestly generated by the sender; no guarantee is implied in the case of malformed ciphertexts". The MALFORMED_RK and RK_MISMATCH refusals on this page are implementation hygiene, outside both papers’ models — worth having, not scheme properties.'
    ),
    p(
      'The AFGH scheme is written in its original papers for a symmetric pairing. BLS12-381 is Type-3, so the source-group roles are split across G1 and G2. The pairing requires opposite source groups. This exhibit chooses the smaller G1 encoding for the per-ciphertext component and G2 for the delegation key. The Relay tab explains the choice and the scope of the original security proof.'
    )
  )
);

// ── Behaviour ──────────────────────────────────────────────────────────────

let activeId = TABS[0]!.id;

function setTabStop(id: string): void {
  for (const [tabId, button] of tabButtons) {
    button.tabIndex = tabId === id ? 0 : -1;
  }
}

function activate(id: string): void {
  activeId = id;
  setTabStop(id);
  for (const tab of TABS) {
    const selected = tab.id === id;
    tabButtons.get(tab.id)!.setAttribute('aria-selected', String(selected));
    const host = panelHosts.get(tab.id)!;
    if (selected) host.removeAttribute('hidden');
    else host.setAttribute('hidden', '');
  }
  renderIfNeeded(id);
}

function renderIfNeeded(id: string): void {
  if (rendered.has(id)) return;
  const host = panelHosts.get(id)!;
  const tab = TABS.find((t) => t.id === id)!;
  if (id === 'vectors') renderVectors(host);
  else if (id === 'challenge') mountRekeyRelayChallenge(host.querySelector<HTMLElement>('#challenge')!);
  else tab.render(host);
  rendered.add(id);
}

function renderActive(): void {
  for (const id of rendered) {
    // The Challenge panel holds the student's program and has no scheme of its own.
    if (id === 'challenge') continue;
    replace(panelHosts.get(id)!);
    rendered.delete(id);
  }
  renderIfNeeded(activeId);
}

/** Opening the Challenge tab by hand sets #challenge; another tab removes it from the address. */
function setChallengeHash(challenge: boolean): void {
  const url = `${location.pathname}${location.search}`;
  if (challenge) {
    if (location.hash !== '#challenge') history.replaceState(null, '', `${url}#challenge`);
  } else if (CHALLENGE_HASHES.includes(location.hash) || location.hash.startsWith('#share=')) {
    history.replaceState(null, '', url);
  }
}

/** Does the address ask for the Challenge? Older link names are rewritten to #challenge. */
function challengeFromHash(): boolean {
  if (CHALLENGE_HASHES.slice(1).includes(location.hash)) {
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    return true;
  }
  return location.hash === '#challenge' || location.hash.startsWith('#share=');
}

function openChallenge(): void {
  activate('challenge');
  setTabStop('challenge');
  // A #share= link scrolls the panel itself once it has loaded the shared program.
  if (location.hash.startsWith('#share=')) return;
  requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView({ block: 'start' }));
}

function setScheme(scheme: Scheme): void {
  if (lab.scheme === scheme) return;
  lab.setScheme(scheme);
  for (const [s, b] of schemeButtons) b.setAttribute('aria-pressed', String(s === scheme));
  updateSchemeNote();
  renderActive();
}

function updateSchemeNote(): void {
  schemeNote.textContent =
    lab.scheme === 'bbs98'
      ? 'BBS98 — Blaze, Bleumer and Strauss, EUROCRYPT 1998. The first proxy re-encryption scheme: ElGamal-based, bidirectional, multi-hop, transitive, and broken by collusion.'
      : 'AFGH — Ateniese, Fu, Green and Hohenberger, NDSS 2005, section 3.1 "A Third Attempt". Pairing-based, unidirectional, non-interactive, single-hop, and collusion-safe for the master secret only.';
}

updateSchemeNote();
if (challengeFromHash()) openChallenge();
else activate(TABS[0]!.id);
window.addEventListener('hashchange', () => {
  if (challengeFromHash()) openChallenge();
});
