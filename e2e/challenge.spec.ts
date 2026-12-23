import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'rekey-relay-python-kit.zip',
  reading: '#further-reading',
  readingItems: 4,
  define: 'def recover(oracle) -> bytes:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return 7', says: /returned a number/ },
    { body: 'return bytes(31)', says: /returned 31 bytes/ },
    { body: 'return oracle.info("please")["bob_key"]', says: /nothing between the parentheses/ },
    { body: 'return [oracle.info() for _ in range(17)][0]["bob_key"]', says: /at most 16 calls/ },
    { body: 'return oracle.scale_g2(bytes(96), bytes(32))', says: /no method 'scale_g2'/ },
  ],
};

/** The control multiplies instead of dividing (b × rk = b² ÷ a), so it must never win. */
const EXERCISES: { id: string; starter: string; solution: string; control: string; controlSays: string }[] = [
  {
    id: 'bbs98-collusion',
    starter: program('starters/bbs98_collusion.py'),
    solution: program('solutions/bbs98_collusion.py'),
    control: program('solutions/bbs98_collusion.py').replace('a = b * pow(rk, -1, r) % r', 'a = b * rk % r'),
    controlSays: 'Alice’s private mail stayed closed',
  },
];

/**
 * The AFGH exercise measures the improved scheme: its worked program is meant to lose every game,
 * so it is not in the shared loop below. Its control scales rk by b2 instead of b2⁻¹.
 */
const AFGH = {
  id: 'afgh-collusion',
  starter: program('starters/afgh_collusion.py'),
  solution: program('solutions/afgh_collusion.py'),
  control: program('solutions/afgh_collusion.py').replace('pow(b2, -1, r)', 'b2'),
};

test.describe('Python Challenge in this lab', () => {
  test.describe.configure({ timeout: 240_000 });

  test('afgh-collusion: every program loses, and each result says what its key opened', async ({ page }) => {
    for (const exercise of EXERCISES) expect(exercise.control).not.toBe(exercise.solution);
    expect(AFGH.control).not.toBe(AFGH.solution);
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(AFGH.id);
    await expect(page.locator('#student-code')).toHaveValue(AFGH.starter);
    expect(AFGH.starter).toContain(LAB.define);
    expect(await wins(page, AFGH.starter)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Not a scalar from 1 to r − 1');
    expect(await wins(page, AFGH.control)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Neither copy opened');
    // The worked program recovers the weak key. It opens the level-2 copy and never the level-1 mail.
    expect(await wins(page, AFGH.solution)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('Only the level-2 copy opened');
    await expect(page.locator('#student-trial')).toContainText('no pairing takes a GT element');
    await expect(page.locator('#student-success')).toHaveText(/^0/);
    await page.locator('#student-worked summary').click();
    await expect(page.locator('#student-worked-code')).toHaveText(AFGH.solution);
  });

  test('afgh-collusion: a wrong scale_g2 call or a wrong answer length is an error', async ({ page }) => {
    await page.goto('./#challenge');
    await page.locator('#student-exercise').selectOption(AFGH.id);
    const rk = 'oracle.info()["rekey"]';
    for (const [body, says] of [
      [`return oracle.scale_g2(${rk})`, /two values: a 96-byte G2 point and a 32-byte scalar/],
      [`return oracle.scale_g2(${rk}, bytes(32))`, /scalar must be from 1 to r − 1/],
      [`return oracle.scale_g2(bytes(96), (2).to_bytes(32, "big"))`, /not a point of G2/],
      ['return bytes(48)', /32 bytes for a scalar or 96 bytes.*returned 48 bytes/],
    ] as const) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
  });

  test('the Challenge is the last tab, survives a scheme switch and opens from every link', async ({ page }) => {
    await page.goto('.');
    const tab = page.getByRole('tab').last();
    // Named by its title alone: the strip's two-digit number is aria-hidden.
    await expect(tab).toHaveAccessibleName('Challenge');
    await expect(tab).toHaveAttribute('aria-controls', 'panel-challenge');
    await expect(page.locator('#panel-challenge')).toHaveAttribute('aria-labelledby', 'tab-challenge');
    // The callout opens the tab and scrolls to the panel below the sticky top bar.
    await page.locator('.challenge-callout a').click();
    await expect(tab).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    const top = await page.locator('#challenge').evaluate((node) => node.getBoundingClientRect().top);
    const bar = await page.locator('.cl-topbar').evaluate((node) => node.getBoundingClientRect().bottom);
    expect(top).toBeGreaterThanOrEqual(bar - 1);
    // A program being written survives a scheme switch and new keys.
    await page.locator('#student-code').fill(`${EXERCISES[0]!.control}\n# my notes\n`);
    await page.locator('.seg-btn', { hasText: 'AFGH' }).click();
    await page.getByRole('button', { name: 'New keys for everyone' }).click();
    await page.getByRole('tab', { name: /Collusion/ }).click();
    await expect(page).not.toHaveURL(/#challenge$/);
    await tab.click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#student-code')).toHaveValue(`${EXERCISES[0]!.control}\n# my notes\n`);
    await expect(page.locator('#challenge')).toHaveCount(1);
    // Arrow keys reach the new tab, and End lands on it.
    await page.getByRole('tab', { name: /The Relay/ }).focus();
    await page.keyboard.press('End');
    await expect(tab).toBeFocused();
    await page.keyboard.press('ArrowRight');
    await expect(page.getByRole('tab', { name: /The Relay/ })).toBeFocused();
    // Every other link name and a shared program open the tab too.
    for (const anchor of ['#challenge', '#student-adversary', '#attack-challenge']) {
      await page.goto(`./${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.getByRole('tab').last()).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
