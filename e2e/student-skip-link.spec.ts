import { expect, test } from "@playwright/test";

test.use({ javaScriptEnabled: false });

for (const width of [390, 1280]) {
  test(`skip to content focuses the KyberSlash lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 840 });
    await page.goto("./");
    const skip = page.getByRole("link", { name: "Skip to content", exact: true });
    await expect(skip).toHaveCount(1);
    await page.keyboard.press("Tab");
    await expect(skip).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("main")).toBeFocused();
    await expect(page).toHaveURL(/#main-content$/);
  });
}
