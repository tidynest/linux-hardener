// =============================================================================
// DESIGN TESTS (T-DESIGN)
// =============================================================================
//
// A design is the whole look and a theme only its colours. Both are chosen in
// Settings and both are stored. The rest of the suite runs in one design, the
// default or the one in GUI_DESIGN, so the last group here opens every page in
// every design and checks what a broken design breaks first.

const { test, expect } = require('@playwright/test');
const { loadApp, runScan, selectTheme } = require('./helpers');

// In the order Settings lists them. T-DESIGN-01 compares it with the page.
const DESIGNS = [
  'star-fort',
  'strip-board',
  'front-panel',
  'plain-letter',
  'tempered-steel',
];

const ROUTES = ['/', '/analysis', '/hardening', '/fleet', '/fleet-apply', '/scheduler', '/settings'];

const plate = (page, id) => page.locator(`#design-plate-${id}`);
const html = (page) => page.locator('html');

/** Opens Settings with this as the stored design, or with nothing stored. */
async function openSettingsWith(page, stored) {
  await loadApp(page, '/settings');
  await page.evaluate((id) => {
    if (id) localStorage.setItem('design', id);
    else localStorage.removeItem('design');
  }, stored);
  await loadApp(page, '/settings');
}

test.describe('Design choice', () => {
  test('T-DESIGN-01: a new user gets the first design and can see all of them', async ({ page }) => {
    await openSettingsWith(page, null);
    await expect(html(page)).toHaveAttribute('data-design', DESIGNS[0]);

    const group = page.getByRole('radiogroup', { name: 'Design', exact: true });
    const ids = await group
      .getByRole('radio')
      .evaluateAll((els) => els.map((el) => el.id.replace('design-plate-', '')));
    expect(ids).toEqual(DESIGNS);
    await expect(plate(page, DESIGNS[0])).toHaveAttribute('aria-checked', 'true');
  });

  // The two choices are separate signals and separate storage keys, so one
  // could overwrite the other without either looking wrong alone.
  test('T-DESIGN-02: a design applies at once, keeps the theme and survives a reload', async ({
    page,
  }) => {
    await openSettingsWith(page, null);
    await selectTheme(page, 'fortress');
    await plate(page, 'plain-letter').click();
    await expect(html(page)).toHaveAttribute('data-design', 'plain-letter');
    await expect(html(page)).toHaveAttribute('data-theme', 'fortress');

    await loadApp(page, '/');
    await expect(html(page)).toHaveAttribute('data-design', 'plain-letter');
    await expect(html(page)).toHaveAttribute('data-theme', 'fortress');
  });

  test('T-DESIGN-03: the arrow keys move the choice, with one tab stop', async ({ page }) => {
    await openSettingsWith(page, DESIGNS[0]);
    await plate(page, DESIGNS[0]).focus();
    await page.keyboard.press('ArrowLeft');
    await expect(plate(page, DESIGNS[4])).toBeFocused();
    await expect(html(page)).toHaveAttribute('data-design', DESIGNS[4]);
    await page.keyboard.press('ArrowRight');
    await expect(plate(page, DESIGNS[0])).toBeFocused();
    await page.keyboard.press('End');
    await expect(plate(page, DESIGNS[4])).toHaveAttribute('aria-checked', 'true');

    const stops = await page
      .locator('.design-grid [role="radio"]')
      .evaluateAll((els) => els.filter((el) => el.tabIndex === 0).map((el) => el.id));
    expect(stops).toEqual([`design-plate-${DESIGNS[4]}`]);
  });

  test('T-DESIGN-04: an unknown stored design falls back to the first', async ({ page }) => {
    await openSettingsWith(page, 'no-such-design');
    await expect(html(page)).toHaveAttribute('data-design', DESIGNS[0]);
  });
});

test.describe('Every design', () => {
  for (const design of DESIGNS) {
    test(`T-DESIGN-05: ${design} draws every page without an error or a sideways scroll`, async ({
      page,
    }) => {
      const errors = [];
      page.on('pageerror', (error) => errors.push(error.message));
      // A refused inline style only shows here. The desktop window refuses it
      // too, and the drawing is then blank there.
      page.on('console', (message) => {
        if (/Content Security Policy|panicked/.test(message.text())) errors.push(message.text());
      });
      await page.addInitScript((id) => localStorage.setItem('design', id), design);
      for (const route of ROUTES) {
        await loadApp(page, route);
        if (route === '/' || route === '/analysis') await runScan(page);
        await expect(html(page)).toHaveAttribute('data-design', design);
        await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1);
        await expect(page.getByRole('navigation', { name: 'Main navigation' })).toBeVisible();
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        expect(overflow, `${design} ${route} scrolls sideways`).toBeLessThanOrEqual(0);
      }
      expect(errors).toEqual([]);
    });
  }
});
