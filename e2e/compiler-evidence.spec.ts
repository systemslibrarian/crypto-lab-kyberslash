import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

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
    await expect(exhibit.locator('.trace-card--safe footer')).toContainText('Range (max − min): 0 cycles');
  }
  const scan = await new AxeBuilder({ page }).include('#exhibit-2 .verdict')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('measurement labels advance and the flat trace stays scoped to the model', async ({ page }) => {
  await page.goto('./');
  const exhibit = page.locator('#exhibit-2');
  const latest = exhibit.locator('.trace-card--safe .trace-list li').first();
  await expect(exhibit.locator('.why-leak-flat-note')).toContainText('This simulation assigns a fixed cost');
  await expect(exhibit.locator('.why-leak-flat-note')).toContainText('the emitted instructions and the target processor');
  await expect(latest).toContainText('Decapsulation 6:');
  await exhibit.getByRole('button', { name: 'Next measurement' }).click();
  await expect(latest).toContainText('Decapsulation 7:');
  await exhibit.getByRole('button', { name: 'Run 100 measurements' }).click();
  await expect(exhibit).toHaveAttribute('aria-busy', 'false');
  await expect(latest).toContainText('Decapsulation 107:');
  await page.getByRole('button', { name: 'Cortex-M4', exact: true }).click();
  await expect(latest).toContainText('Decapsulation 6:');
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
  await expect(traces.locator('.trace-card--safe footer')).toContainText('Distinct whole-cycle values: 1');
  const scan = await new AxeBuilder({ page }).include('#exhibit-2')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  const otherTarget = page.getByRole('button', { name: 'Cortex-M4', exact: true });
  await otherTarget.press('Enter');
  await expect(window).toContainText('Showing all 6 simulated measurement pairs.');
  await expect(otherTarget).toBeFocused();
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
    await expect(traces.locator('.trace-card--safe .trace-list li').first()).toContainText('Decapsulation 7:');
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
