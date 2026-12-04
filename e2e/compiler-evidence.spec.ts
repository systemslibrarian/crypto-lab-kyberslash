import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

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
  await exhibit.getByRole('button', { name: 'Patched Barrett reduction' }).press('Enter');
  await expect(exhibit.getByRole('button', { name: 'Patched Barrett reduction' })).toHaveAttribute('aria-pressed', 'true');
  await expect(exhibit.getByText(/browser model assigns them one cost/)).toBeVisible();
  await expect(exhibit.getByText(/mul and shift cost the same on every operand/)).toHaveCount(0);
  const link = exhibit.getByRole('link', { name: 'compiled-code evidence worksheet' });
  const href = await link.getAttribute('href');
  expect(href).toBeTruthy();
  const worksheet = await request.get(new URL(href!, page.url()).href);
  expect(worksheet.ok()).toBe(true);
  expect(await worksheet.text()).toMatch(/target triple[\s\S]*link-time optimization[\s\S]*SHA-256[\s\S]*unmeasured/);
  const accessibility = await new AxeBuilder({ page })
    .include('#exhibit-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(accessibility.violations).toEqual([]);
});
