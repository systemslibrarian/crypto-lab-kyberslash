import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

test('range readout explains zero denominator without attributing timing spread to secrets', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#exhibit-2');
  const exhibit = page.locator('#exhibit-2');
  for (const target of ['Cortex-A7', 'Cortex-M4']) {
    await page.getByRole('button', { name: target, exact: true }).click();
    const verdict = exhibit.getByRole('status');
    await expect(verdict).toContainText('Undefined (patched range is zero)');
    await expect(verdict).toContainText('Timing spread alone does not establish secret-dependent behavior.');
    await expect(verdict).toContainText('same-input baseline');
    await expect(verdict.getByText('Range ratio', { exact: true }))
      .toHaveAccessibleName(/ratio: vulnerable range divided by patched range in this simulation/);
    await expect(exhibit.locator('.trace-card--safe .trace-card-summary')).toContainText('Range (max − min): 0 cycles');
  }
  const scan = await new AxeBuilder({ page }).include('#exhibit-2 .verdict')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the patched number line identifies an assigned cost on both targets', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#exhibit-1');
  const figure = page.locator('.bands-figure').filter({ has: page.locator('.bands-track--flat') });
  for (const target of ['Cortex-A7', 'Cortex-M4']) {
    await page.getByRole('button', { name: target, exact: true }).press('Enter');
    await expect(figure.locator('figcaption')).toContainText('Patched path · fixed modeled cost');
    await expect(figure.locator('figcaption')).toContainText(target);
    await expect(figure.getByRole('img')).toHaveAccessibleName(/every numerator receives the same assigned cost in this simulation/i);
    await expect(figure.locator('.bands-source')).toContainText('Hardware timing needs separate evidence');
    await expect(page.locator('#exhibit-2 .trace-card--safe header')).toContainText('Barrett reduction, fixed modeled cost');
  }
  const scan = await new AxeBuilder({ page }).include('.barrett').include('#exhibit-2 .trace-card--safe')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('measurement labels advance and the flat trace stays scoped to the model', async ({ page }) => {
  await page.goto('./');
  const exhibit = page.locator('#exhibit-2');
  const latest = exhibit.locator('.trace-card--safe .trace-list li').first();
  await expect(exhibit.locator('.why-leak-flat-note')).toContainText('This simulation assigns a fixed cost');
  await expect(exhibit.locator('.why-leak-flat-note')).toContainText('the emitted instructions and the target processor');
  await expect(exhibit.locator('.section-heading')).toContainText('poly_tomsg');
  await expect(exhibit.locator('.section-heading')).toContainText('A full KEM decapsulation includes other steps');
  await expect(exhibit.locator('.flip-sub')).toContainText('6 matched simulated polynomial-to-message conversions');
  await expect(latest).toContainText('Conversion 6:');
  await exhibit.getByRole('button', { name: 'Next measurement' }).click();
  await expect(latest).toContainText('Conversion 7:');
  await exhibit.getByRole('button', { name: 'Run 100 measurements' }).click();
  await expect(exhibit).toHaveAttribute('aria-busy', 'false');
  await expect(latest).toContainText('Conversion 107:');
  await page.getByRole('button', { name: 'Cortex-M4', exact: true }).click();
  await expect(latest).toContainText('Conversion 6:');
});

test('the oscilloscope identifies the sample window used for its statistics', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#exhibit-2');
  const exhibit = page.locator('#exhibit-2');
  const traces = exhibit.getByRole('group', { name: 'Modeled timing traces' });
  const window = exhibit.locator('#trace-window');
  await expect(window).toContainText('Showing all 6 simulated measurement pairs.');

  await exhibit.getByRole('button', { name: 'Run 100 measurements' }).press('Enter');
  await expect(exhibit).toHaveAttribute('aria-busy', 'false');
  await expect(window).toContainText('Showing the latest 28 of 106 simulated measurement pairs.');
  await expect(traces).toHaveAccessibleDescription(/latest 28 of 106.*means, ranges and distribution/);
  const plottedTraces = traces.locator('polyline');
  await expect(plottedTraces).toHaveCount(2);
  for (const trace of await plottedTraces.all()) {
    const points = await trace.getAttribute('points');
    expect(points?.trim().split(/\s+/)).toHaveLength(28);
  }

  await exhibit.getByRole('button', { name: 'Show statistical distribution' }).press('Enter');
  const histogram = exhibit.getByRole('img', { name: /^Shared modeled-cycle bins/ });
  const description = await histogram.getAttribute('aria-label');
  const bins = [...(description ?? '').matchAll(/vulnerable (\d+), patched (\d+)/g)];
  expect(bins.reduce((sum, bin) => sum + Number(bin[1]), 0)).toBe(28);
  expect(bins.reduce((sum, bin) => sum + Number(bin[2]), 0)).toBe(28);
  expect(bins.filter(bin => Number(bin[2]) > 0)).toHaveLength(1);
  await expect(traces.locator('.trace-card--safe .trace-card-summary')).toContainText('Distinct whole-cycle values: 1');
  const scan = await new AxeBuilder({ page }).include('#exhibit-2')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  const otherTarget = page.getByRole('button', { name: 'Cortex-M4', exact: true });
  await otherTarget.press('Enter');
  await expect(window).toContainText('Showing all 6 simulated measurement pairs.');
  await expect(otherTarget).toBeFocused();
});

test('the oscilloscope exports only the current simulated window', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#exhibit-2');
  const exhibit = page.locator('#exhibit-2');
  const exportButton = exhibit.getByRole('button', { name: 'Export oscilloscope summary' });
  await expect(exportButton).toBeVisible({ timeout: 5_000 });

  async function downloadSummary() {
    const pending = page.waitForEvent('download');
    await exportButton.press('Enter');
    const result = await pending;
    await expect(exportButton).toBeFocused();
    return JSON.parse(await readFile(await result.path(), 'utf8'));
  }

  const first = await downloadSummary();
  expect(first).toMatchObject({ totalPairs: 6, retainedPairs: 6, firstPair: 1, lastPair: 6 });

  await exhibit.getByRole('button', { name: 'Run 100 measurements' }).press('Enter');
  await expect(exhibit).toHaveAttribute('aria-busy', 'false');
  await expect(exportButton).toHaveAccessibleDescription(/latest 28 of 106/);
  await exhibit.getByRole('button', { name: 'Show statistical distribution' }).press('Enter');
  const report = await downloadSummary();
  expect(Object.keys(report).sort()).toEqual([
    'evidence', 'firstPair', 'lastPair', 'operation', 'patched', 'retainedPairs', 'targetModel',
    'totalPairs', 'vulnerable', 'wholeCycleRounding', 'windowLimit',
  ]);
  expect(report).toMatchObject({
    evidence: 'Simulated polynomial-to-message conversion costs. No hardware timing measurements.',
    operation: 'Kyber poly_tomsg',
    totalPairs: 106, retainedPairs: 28, firstPair: 79, lastPair: 106, windowLimit: 28,
    patched: { count: 28, minCycles: 4128, maxCycles: 4128, rangeCycles: 0,
      distinctWholeCycleValues: 1, wholeCycleCounts: [{ cycles: 4128, count: 28 }] },
  });
  await expect(page.locator('.sr-only[role="status"]')).toContainText('28 simulated measurement pairs');

  const histogram = exhibit.getByRole('img', { name: /^Shared modeled-cycle bins/ });
  const label = await histogram.getAttribute('aria-label');
  const bins = [...(label ?? '').matchAll(/(\d+)(?:–(\d+))? cycles: vulnerable (\d+), patched (\d+)/g)];
  expect(bins).toHaveLength(10);
  for (const [path, countIndex] of [['vulnerable', 3], ['patched', 4]] as const) {
    const { count, minCycles, maxCycles, distinctWholeCycleValues, wholeCycleCounts } = report[path];
    const values = wholeCycleCounts.map(({ cycles }: { cycles: number }) => cycles);
    expect(values).toHaveLength(distinctWholeCycleValues);
    expect(Math.min(...values)).toBe(Math.round(minCycles));
    expect(Math.max(...values)).toBe(Math.round(maxCycles));
    const counts = new Map<number, number>(wholeCycleCounts.map(({ cycles, count }: { cycles: number; count: number }) => [cycles, count]));
    expect([...counts.values()].reduce((sum, count) => sum + count, 0)).toBe(28);
    expect(count).toBe(28);
    for (const bin of bins) {
      const minimum = Number(bin[1]);
      const maximum = Number(bin[2] ?? bin[1]);
      const count = [...counts].reduce((sum, [cycles, count]) =>
        cycles >= minimum && cycles <= maximum ? sum + count : sum, 0);
      expect(count).toBe(Number(bin[countIndex]));
    }
  }

  await page.getByRole('button', { name: 'Cortex-M4', exact: true }).press('Enter');
  const switched = await downloadSummary();
  expect(switched).toMatchObject({
    totalPairs: 6, retainedPairs: 6, firstPair: 1, lastPair: 6,
    patched: { wholeCycleCounts: [{ cycles: 1824, count: 6 }] },
  });
  expect(switched.targetModel).not.toBe(first.targetModel);
  const scan = await new AxeBuilder({ page }).include('#exhibit-2')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('patched code distinguishes arithmetic from target timing evidence', async ({ page, request }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  await expect(page.locator('.topbar')).toContainText('reduced teaching secret modeled on ML-KEM-768');
  await expect(page.getByRole('region', { name: 'Reduced teaching secret status' })).toContainText(
    '0 / 768 coefficients revealed',
  );
  const poster = await request.get(new URL('poster.svg', page.url()).href);
  expect(poster.ok()).toBe(true);
  expect(await poster.text()).toContain('flat by design in this model');
  await expect(page.locator('meta[property="og:image:alt"]')).toHaveAttribute(
    'content', /KyberSlash simulation:.*reduced teaching secret/,
  );
  await expect(page.getByText(/simulated timing difference comes from the division costs/)).toBeVisible();
  await expect(page.getByText(/real timing difference requires controls and investigation/)).toBeVisible();
  await expect(page.getByText(/patched model supplies no division-based timing signal/)).toBeVisible();
  const exhibit = page.locator('#exhibit-1');
  await expect(exhibit.locator('.barrett-lead')).toContainText('ranges from 1,664 to 8,320 in steps of two');
  await expect(exhibit).toContainText('coefficient 2497 gives t = 2 and output bit 0');
  await exhibit.getByRole('button', { name: 'Patched Barrett reduction' }).press('Enter');
  await expect(exhibit.getByRole('button', { name: 'Patched Barrett reduction' })).toHaveAttribute('aria-pressed', 'true');
  await expect(exhibit.getByText(/browser model assigns them one cost/)).toBeVisible();
  await expect(exhibit.getByText(/annotated excerpt shows the replacement arithmetic/)).toBeVisible();
  await expect(exhibit.getByText(/Check emitted instructions for the selected build/)).toBeVisible();
  await expect(exhibit.getByText(/mul and shift cost the same on every operand/)).toHaveCount(0);
  const composition = page.locator('#exhibit-5 .callout').filter({ hasText: 'KyberSlash2 in one line' });
  await expect(composition).toContainText('the ciphertext, which encapsulation already returns');
  await expect(composition).toContainText('keeps the resulting comparison ciphertext internal');
  await expect(composition).toContainText('applies to this specific leakage');
  const link = exhibit.getByRole('link', { name: 'compiled-code evidence worksheet' });
  const href = await link.getAttribute('href');
  expect(href).toBeTruthy();
  const worksheet = await request.get(new URL(href!, page.url()).href);
  expect(worksheet.ok()).toBe(true);
  const worksheetText = await worksheet.text();
  expect(worksheetText).toMatch(/target triple[\s\S]*link-time optimization[\s\S]*SHA-256[\s\S]*unmeasured/);
  expect(worksheetText).toContain('same-input A/A baseline');
  expect(worksheetText).toContain('benign positive control with a known timing difference');
  expect(worksheetText).toContain('Keep a timing claim open when either control fails');
  expect(worksheetText).toContain('log failed and excluded trials');
  expect(worksheetText).toContain('0, 1 and 0 after reducing the quotients modulo 2');
  expect(worksheetText).toContain('inspect the final linked binary');
  const accounting = page.locator('#exhibit-3').getByText(/possible sequences/);
  await expect(accounting).toContainText('1,217.25 bits');
  await expect(accounting).toContainText('all sequences are equally likely');
  await expect(accounting).toContainText('two storage bits per coefficient');
  const accessibility = await new AxeBuilder({ page })
    .include('#exhibit-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(accessibility.violations).toEqual([]);
});

test('playback speed does not promise a match in the patched model', async ({ page }) => {
  await page.goto('./#exhibit-3');
  const exhibit = page.locator('#exhibit-3');
  const implementation = exhibit.locator('.attack-line').filter({ hasText: 'Implementation:' });
  await expect(implementation).toContainText('Simulated variable-cost path');
  await exhibit.getByRole('button', { name: 'Patched path', exact: true }).click();
  await expect(implementation).toContainText('Simulated fixed-cost path');
  await expect(exhibit.locator('.meter-stack')).toContainText('The same assumed rate applies to both modeled targets');
  await exhibit.getByRole('button', { name: '16×', exact: true }).press('Enter');
  await expect(exhibit.locator('.speed-hint')).toHaveText('fast-forward to the model’s result');
  await expect(exhibit.getByRole('region', { name: 'Reduced teaching secret status' }))
    .toContainText('0 / 768 coefficients revealed');
});

test('the paired timing plots use the same vertical scale as the overlay', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#exhibit-2');
  const exhibit = page.locator('#exhibit-2');
  const traces = exhibit.getByRole('group', { name: 'Modeled timing traces' });
  for (const target of ['Cortex-A7', 'Cortex-M4']) {
    await page.getByRole('button', { name: target, exact: true }).click();
    await expect(traces).toHaveAccessibleDescription(/share one vertical scale.*simulated cycles/);
    for (const [card, overlay] of [['danger', 'vulnerable'], ['safe', 'patched']]) {
      const points = await exhibit.locator(`.flip-line--${overlay}`).getAttribute('points');
      expect(points).toBeTruthy();
      await expect(traces.locator(`.trace-card--${card} polyline`)).toHaveAttribute('points', points!);
    }
    await exhibit.getByRole('button', { name: 'Next measurement' }).click();
    await expect(traces.locator('.trace-card--safe .trace-list li').first()).toContainText('Conversion 7:');
  }
  const scan = await new AxeBuilder({ page }).include('#exhibit-2 .trace-grid')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the defensive arithmetic explains full-width products and the tour labels each path', async ({ page, request }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./#exhibit-1');
  const exhibit = page.locator('#exhibit-1');
  await expect(exhibit.locator('.barrett-col--safe')).toContainText('floor((2·w + 1664) × 1,290,168 / 2³²)');
  await expect(exhibit.locator('.barrett')).toContainText('Math.floor(product / 2 ** 32)');
  await expect(exhibit.locator('.barrett')).toContainText('A JavaScript Number shift uses only 32 bits');
  await expect(page.locator('.hero-cta-hint')).toContainText('returns to the vulnerable model for the recovery demonstration');

  const href = await exhibit.getByRole('link', { name: 'compiled-code evidence worksheet' }).getAttribute('href');
  expect(href).toBeTruthy();
  const worksheet = await request.get(new URL(href!, page.url()).href);
  await expect(worksheet).toBeOK();
  const worksheetText = await worksheet.text();
  expect(worksheetText).toContain('8,589,938,544');
  expect(worksheetText).toContain('keep the full product');
  const scan = await new AxeBuilder({ page }).include('#exhibit-1 .barrett')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
