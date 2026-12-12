import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('stopping the patched classroom model announces the stop and its coefficient count', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const exhibit = page.locator('#exhibit-3');
  await exhibit.locator('[data-action="mode-patched"]').press('Enter');
  await expect(exhibit.locator('[data-action="mode-patched"]')).toHaveAttribute('aria-pressed', 'true');

  // Hold the next frame so Stop is exercised on every browser speed.
  await page.evaluate(() => {
    const original = window.requestAnimationFrame;
    const pending: FrameRequestCallback[] = [];
    window.requestAnimationFrame = (callback) => pending.push(callback);
    document.addEventListener('resume-test-frames', () => {
      window.requestAnimationFrame = original;
      for (const callback of pending) original.call(window, callback);
    }, { once: true });
  });

  await exhibit.getByRole('button', { name: 'Launch KyberSlash attack' }).press('Enter');
  await expect(exhibit).toHaveAttribute('aria-busy', 'true');
  await exhibit.getByRole('button', { name: 'Stop', exact: true }).press('Enter');
  await page.evaluate(() => document.dispatchEvent(new Event('resume-test-frames')));
  await expect(exhibit).toHaveAttribute('aria-busy', 'false');

  const message = 'Simulation stopped. 0 of 768 classroom coefficients revealed.';
  const announcement = page.locator('[role="status"][aria-live="polite"][aria-atomic="true"]');
  await expect(announcement).toHaveText(message);
  await expect(page.locator('.live-status__text')).toHaveText(message);
  await expect(exhibit.getByRole('button', { name: 'Launch KyberSlash attack' })).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#exhibit-3')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
