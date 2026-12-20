import { el, list, p, replace, scrollRegion, verdict } from './dom';
import type { Lab } from './lab';

/**
 * The persistent proxy view.
 *
 * It sits below the tabs and accumulates recorded fields across exercises.
 * Each entry describes fields from a key or ciphertext, or a refusal.
 *
 * The last line searches every recorded byte array for the UTF-8 byte sequence
 * currently in the Relay textarea. It reports an occurrence, not a semantic
 * classification: unrelated binary fields can contain the same bytes by
 * chance, especially for short messages.
 */

export function renderProxyView(lab: Lab, host: HTMLElement): HTMLElement {
  const section = el('section', { class: 'proxyview', 'aria-labelledby': 'proxyview-title' });

  const head = el('div', { class: 'proxyview-head' }, [
    el('h2', { id: 'proxyview-title', class: 'proxyview-title', text: 'The proxy’s view' }),
    el('p', {
      class: 'hint',
      text: 'Recorded fields from the local relay, including its outputs. The same bytes count again if they appear in a later entry. Long hex values show a prefix. The displayed sizes count the full fields. The journal persists across tabs.',
    }),
  ]);
  section.appendChild(head);

  const summary = el('p', { class: 'exposure', role: 'status', 'aria-label': 'Proxy exposure summary' });
  section.appendChild(summary);
  const details = el('div');
  section.appendChild(details);
  let previousExplanation: string | undefined;

  const journal = scrollRegion('journal', 'Proxy journal, scrollable');
  section.appendChild(journal);

  function renderSummary(): void {
    const count = lab.proxy.journal.length;
    const needle = new TextEncoder().encode(lab.message);
    const bytes = lab.proxy.bytesHandled();
    const hit = lab.proxy.findPlaintextExposure(needle);
    let label = 'message-byte occurrences: 0';
    let style = 'pill-ok';
    let explanation = 'The search found no match for the Relay input in the recorded byte fields. A zero count for this input and journal cannot establish secrecy.';
    if (needle.length === 0) {
      label = 'Search skipped';
      style = '';
      explanation = 'Enter a nonempty Relay message to search the journal for its UTF-8 bytes.';
    } else if (bytes === 0) {
      label = 'Search pending';
      style = '';
      explanation = 'The proxy has no recorded bytes to search. Run the relay to collect evidence.';
    } else if (hit) {
      label = 'MESSAGE BYTES OCCUR';
      style = 'pill-bad';
    }

    const countText = `${count} journal entr${count === 1 ? 'y' : 'ies'} · `;
    const byteText = `${bytes} recorded field bytes · `;
    if (summary.textContent !== countText + byteText + label) {
      replace(summary,
        el('span', { text: countText }),
        el('span', { text: byteText }),
        el('span', { class: `pill ${style}`, text: label }),
      );
    }

    // Keep the interpretation available next to the status without repeating it on every input.
    if (hit) {
      explanation = `Found at journal entry ${hit.seq}, field "${hit.field}", offset ${hit.offset}. This raw byte match is a warning, not proof that the proxy learned or semantically holds the plaintext: unrelated binary data can contain the same sequence by chance, especially for short messages.`;
    }
    if (explanation === previousExplanation) return;
    previousExplanation = explanation;
    replace(details, hit
      ? verdict('alarm', 'The message byte sequence occurs in the proxy journal', explanation)
      : p(explanation, 'hint'));
  }

  function render(): void {
    renderSummary();
    const entries = lab.proxy.journal;
    replace(
      journal,
      entries.length === 0
        ? p('The relay has handled nothing so far.', 'hint')
        : list(
            'journal-list',
            entries.map((e) =>
              el('div', { class: 'journal-entry' }, [
                el('div', { class: 'journal-head' }, [
                  el('span', { class: 'journal-seq', text: `#${e.seq}` }),
                  el('span', { class: `journal-kind ${kindClass(e.kind)}`, text: kindLabel(e.kind) }),
                  el('span', { text: e.summary }),
                  e.refusalCode ? el('span', { class: 'code-tag code-fail', text: e.refusalCode }) : null,
                ]),
                e.fields.length === 0
                  ? null
                  : el(
                      'ul',
                      { class: 'journal-fields', role: 'list' },
                      e.fields.map((f) =>
                        el('li', { role: 'listitem' }, [
                          el('span', { class: 'fname', text: `${f.name} (${f.hex.length / 2} bytes): ` }),
                          el('span', { text: f.hex.length > 96 ? `${f.hex.slice(0, 96)}…` : f.hex }),
                        ])
                      )
                    ),
              ])
            )
          )
    );
  }

  lab.onProxyChange(render);
  lab.onMessageChange(renderSummary);
  render();
  host.appendChild(section);
  return section;
}

function kindLabel(kind: string): string {
  switch (kind) {
    case 'rekey-installed':
      return 'KEY IN';
    case 'rekey-revoked':
      return 'KEY OUT';
    case 'ciphertext-in':
      return 'CT IN';
    case 'ciphertext-out':
      return 'CT OUT';
    default:
      return 'REFUSED';
  }
}

function kindClass(kind: string): string {
  switch (kind) {
    case 'rekey-installed':
    case 'rekey-revoked':
      return 'kind-key';
    case 'ciphertext-in':
      return 'kind-in';
    case 'ciphertext-out':
      return 'kind-out';
    default:
      return 'kind-refused';
  }
}
