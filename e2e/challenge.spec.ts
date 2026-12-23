import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Recover',
  level: 'Advanced',
  kit: 'kyberslash-python-kit.zip',
  reading: '#further-reading',
  readingItems: 1,
  define: 'def recover(oracle) -> list[int]:',
  /** Programs that break a rule of the game, and words the error must contain. The unit tests hold the other rules. */
  misuse: [
    { body: 'return "10-110-101"', says: /must return a list of 8 numbers, each -1, 0 or 1/ },
    { body: 'return [0] * 7', says: /must return exactly 8 numbers, but your list has 7/ },
    { body: 'return oracle.time_patched([100] * 7 + [3329], 1)', says: /The offset at position 7 is not a whole number from 0 to 3328/ },
    { body: 'return oracle.time_vulnerable([100] * 8, 641)', says: /Over budget: this game allows 640 queries in total/ },
    { body: 'return [oracle.info() for _ in range(9)]', says: /at most 8 calls/ },
  ],
};

/**
 * The control is the finished attack on the patched path. Every time is 4,128 cycles there, so it answers -1
 * eight times. That is right in (5/16)^8 = 0.009% of the games: ten games without a win have a chance of 99.9%.
 * The starter answers +1 eight times, with the same chance. The solution loses at most 0.21% of its games
 * when the noise of all divisions is independent, so ten games in a row are won with a chance above 97%.
 * The noise of the lab is spread more evenly than independent noise, and the real chance is higher.
 */
const EXERCISES = [
  {
    id: 'kyberslash-timing-recovery',
    starter: program('starters/timing_recovery.py'),
    solution: program('solutions/timing_recovery.py'),
    control: program('solutions/timing_recovery.py').replace('measure = oracle.time_vulnerable', 'measure = oracle.time_patched'),
    controlSays: 'All your timings came from the patched path. Its time never changes',
  },
];

test('the control program is the solution on the patched path', () => {
  const { solution, control } = EXERCISES[0]!;
  expect(control).not.toBe(solution);
  expect(control).toContain('measure = oracle.time_patched');
});

test('the quick reference names the return type of this lab', async ({ page }) => {
  await page.goto('./#challenge');
  await page.locator('#student-python-reference summary').click();
  const reference = page.locator('#student-python-reference ul');
  await expect(reference).toContainText('recover(oracle) returns a list of 8 numbers, each -1, 0 or 1');
  await expect(reference).not.toContainText('serialized bytes');
  await expect(reference).not.toContainText('byte format on the card');
});

test('using the exhibits keeps the student\'s program, and the game keeps its own target', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('./#challenge');
  await page.locator('#student-code').fill(EXERCISES[0]!.solution);
  await page.locator('[data-action="set-platform-m4"]').click();
  await expect(page.locator('[data-action="set-platform-m4"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#student-code')).toHaveValue(EXERCISES[0]!.solution);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-trial')).toContainText('All 8 coefficients recovered', RUNTIME);
  // The next trace of the exhibit still belongs to the Cortex-M4. Its times lie between about 1,824 and 2,336 cycles,
  // and every time of the Cortex-A7 is above 11,000.
  await expect(page.locator('[data-action="set-platform-m4"]')).toHaveAttribute('aria-pressed', 'true');
  await page.locator('[data-action="next-measurement"]').click();
  await expect(page.locator('.trace-card--danger .trace-card-summary')).toContainText(/Mean: [12],\d\d\d cycles/);
});

test('the page has one footer after the Challenge, and it stays when the exhibits are drawn again', async ({ page }) => {
  await page.goto('.');
  // The exhibit strip ends with the Challenge. Its number is hidden, so the link is named by its title alone.
  const last = page.locator('.exhibit-strip a').last();
  await expect(last).toHaveAccessibleName('Challenge');
  await last.click();
  await expect(page).toHaveURL(/#challenge$/);
  await expect(page.locator('#challenge h2').first()).toBeInViewport();
  await page.locator('[data-action="set-platform-m4"]').click();
  await expect(page.locator('.scripture-footer')).toHaveCount(1);
  await expect(page.locator('main footer')).toHaveCount(0);
  // The Challenge ends <main>. Further reading, Related demos and the footer follow it, in that order.
  expect(await page.evaluate(() => {
    const parts = ['main', '#further-reading', '.related-demos', 'footer.scripture-footer'].map((selector) =>
      document.querySelector(selector),
    );
    const follows = (a: Element | null, b: Element | null) =>
      Boolean(a && b && a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING);
    return {
      last: document.querySelector('main')?.lastElementChild?.id,
      ordered: parts.every((part, index) => index === 0 || follows(parts[index - 1]!, part)),
    };
  })).toEqual({ last: 'challenge', ordered: true });
  await expect(page.locator('footer.scripture-footer')).toHaveText(
    'So whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31',
  );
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
