// =============================================================================
// SHARED MODAL SHELL (T-MODAL-01..09) - Linux Hardener GUI Tests
// =============================================================================
// Focus and Escape behaviour that `components/modal.rs` gives every dialog.
// What a particular dialog shows is covered by that dialog's own spec.
//
// Every test waits for the dialog to hold focus before pressing a key. Focus
// moves in an effect after mount, so a key pressed on visibility alone can
// still land on the opener.
// =============================================================================

const { test, expect } = require('@playwright/test');
const { loadApp, runScan } = require('./helpers');

const dialog = (page) => page.getByRole('dialog');

// Scan, expand one finding, open its exception form. Returns the opener.
async function openExceptionModal(page) {
  await loadApp(page, '/analysis');
  await runScan(page);
  await page.getByRole('button', { name: 'Bluetooth service enabled' }).click();
  const opener = page.getByRole('button', { name: 'Accept This Finding', exact: true });
  await opener.click();
  await expect(dialog(page)).toBeFocused();
  return opener;
}

// History tab -> first checkpoint's Roll back button.
async function openRollbackModal(page) {
  await page.getByRole('tab', { name: 'History' }).click();
  await page.getByRole('button', { name: 'Roll back', exact: true }).first().click();
  await expect(dialog(page)).toBeFocused();
}

// Open the Add Host form and fill in what Save needs.
async function openHostForm(page) {
  await page.getByRole('button', { name: 'Add Host', exact: true }).first().click();
  await expect(dialog(page)).toBeFocused();
  await page.getByLabel('Display Name').fill('web-09');
  await page.getByLabel('Hostname / IP').fill('192.0.2.9');
}

test.describe('Modal shell', () => {
  // T-MODAL-01: Tab and Shift+Tab wrap at the ends of the dialog
  //
  // "Accept Finding" is the last button in the markup but is disabled until a
  // reason is typed, so the last stop is Cancel at first. Typing the reason
  // moves the end, which a list taken once on mount would miss.
  test('T-MODAL-01: Tab and Shift+Tab stay inside the dialog', async ({ page }) => {
    await openExceptionModal(page);
    const reason = page.getByLabel('Reason');
    const cancel = dialog(page).getByRole('button', { name: 'Cancel', exact: true });
    const submit = dialog(page).getByRole('button', { name: 'Accept Finding', exact: true });

    await page.keyboard.press('Shift+Tab');
    await expect(cancel).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(reason).toBeFocused();

    await reason.fill('laptop needs it');
    await expect(submit).toBeEnabled();
    await page.keyboard.press('Shift+Tab');
    await expect(submit).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(reason).toBeFocused();
  });

  // T-MODAL-02: Closing gives focus back to the opener, by either route
  test('T-MODAL-02: focus returns to the control that opened the dialog', async ({ page }) => {
    const opener = await openExceptionModal(page);
    await dialog(page).getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(dialog(page)).toHaveCount(0);
    await expect(opener).toBeFocused();

    await opener.press('Enter');
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await expect(opener).toBeFocused();
  });

  // T-MODAL-03: A stage with no control keeps focus on the dialog
  //
  // Restoring has no button. The result stage that replaces it does, and
  // Shift+Tab must find it without the dialog having been remounted. A press on
  // the backdrop does not dismiss while Restoring, and must not move focus to
  // the page behind either.
  test('T-MODAL-03: the trap follows a dialog that swaps its contents', async ({ page }) => {
    await loadApp(page, '/hardening', 'rollback_mode=hold');
    await openRollbackModal(page);
    await dialog(page).locator('.modal-actions button.btn-danger').click();
    await expect(page.locator('.rollback-restoring')).toBeVisible();
    await expect(dialog(page)).toBeFocused();

    await page.keyboard.press('Tab');
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(dialog(page)).toBeFocused();

    await page.locator('.modal-backdrop').click({ position: { x: 5, y: 5 } });
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(dialog(page)).toBeFocused();

    // The mock installs the release function after its own latency.
    await page.waitForFunction(() => typeof window.__releaseRollback === 'function');
    await page.evaluate(() => window.__releaseRollback());
    await expect(page.locator('.rollback-summary')).toBeVisible({ timeout: 15000 });
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(dialog(page).getByRole('button').last()).toBeFocused();
  });

  // T-MODAL-04: Escape closes the dialog and leaves the open finding open
  //
  // This does not prove that the dialog stops the event. The open row is a
  // signal local to findings_tab.rs, and no Escape handler touches it today:
  // the chain in keyboard.rs clears `selected_finding`, which nothing sets. It
  // guards against a later handler that does. T-MODAL-05 is the test that
  // fails without `stop_propagation`.
  test('T-MODAL-04: Escape in a dialog keeps the finding behind it open', async ({ page }) => {
    await openExceptionModal(page);
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await expect(page.locator('.finding-detail')).toBeVisible();
  });

  // T-MODAL-05: Escape does not reach the global chain in keyboard.rs
  //
  // That chain clears `show_preview`, so an Escape that bubbled out of the
  // rollback dialog would discard the review waiting on the Configure tab. The
  // second half presses Escape with no dialog open and expects the review to
  // go, which proves the first half could have failed.
  test('T-MODAL-05: Escape in a dialog keeps a pending review', async ({ page }) => {
    await loadApp(page, '/hardening');
    await page.getByRole('button', { name: /Preview Changes/i }).click();
    const review = page.locator('.review-panel');
    await expect(review).toBeVisible({ timeout: 10000 });

    await openRollbackModal(page);
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await page.getByRole('tab', { name: 'Configure' }).click();
    await expect(review).toBeVisible();

    await page.keyboard.press('Escape');
    await expect(review).toHaveCount(0);
  });

  // T-MODAL-06: A failed save leaves the host dialog usable from the keyboard
  //
  // Saving disables Save while it holds focus. A browser may then drop focus
  // to the body, where neither Tab nor Escape reaches the dialog.
  test('T-MODAL-06: a failed host save keeps focus in the dialog', async ({ page }) => {
    await loadApp(page, '/fleet', 'error_mode=hostSave');
    await page.getByRole('button', { name: 'Add Host', exact: true }).first().click();
    await expect(dialog(page)).toBeFocused();
    const name = page.getByLabel('Display Name');
    await name.fill('web-09');
    await page.getByLabel('Hostname / IP').fill('192.0.2.9');

    const save = dialog(page).getByRole('button', { name: 'Save', exact: true });
    await save.press('Enter');
    await expect(page.getByText(/Failed to save host/)).toBeVisible();
    await expect(save).toBeEnabled();
    await expect(dialog(page)).toBeFocused();

    await page.keyboard.press('Tab');
    await expect(name).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
  });

  // T-MODAL-07: Closing the Edit dialog without saving keeps focus on Edit
  //
  // Edit sits in a host row, and reloading the host list rebuilds the rows. A
  // reload started by the close would remove Edit just after it got focus back,
  // so any such reload is waited for before the check.
  test('T-MODAL-07: Escape from Edit Host leaves focus on Edit', async ({ page }) => {
    await loadApp(page, '/fleet');
    await page.getByRole('button', { name: 'Expand web-01' }).click();
    const edit = page.getByRole('button', { name: 'Edit', exact: true });
    await edit.click();
    await expect(dialog(page)).toBeFocused();

    await page.evaluate(() => {
      const { core } = window.__TAURI__;
      const invoke = core.invoke;
      window.__hostReloads = [];
      core.invoke = (cmd, args) => {
        const reply = invoke(cmd, args);
        if (cmd === 'list_remote_hosts') window.__hostReloads.push(reply);
        return reply;
      };
    });
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
    await page.evaluate(async () => {
      await Promise.all(window.__hostReloads);
      // One more task, so that a rebuild queued by the reply has run.
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await expect(edit).toBeFocused();
  });

  // T-MODAL-08: The host dialog stays put while its save runs
  //
  // The save closes the dialog itself when it ends. Dismissing it before that
  // removed the form, and the save then called into what was gone, which stops
  // the whole interface. T-MODAL-06 covers a dismissal after a failed save.
  test('T-MODAL-08: a running host save cannot be dismissed', async ({ page }) => {
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await loadApp(page, '/fleet');
    await openHostForm(page);
    await page.evaluate(() => {
      window.__mockLatency = { save_remote_host: 2000 };
    });

    await dialog(page).getByRole('button', { name: 'Save', exact: true }).click();
    const saving = dialog(page).getByRole('button', { name: 'Saving...' });
    await expect(saving).toBeDisabled();
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(saving).toBeVisible();
    await page.locator('.modal-backdrop').click({ position: { x: 5, y: 5 } });
    await expect(saving).toBeVisible();

    await expect(dialog(page)).toHaveCount(0, { timeout: 10000 });
    await expect(page.getByRole('checkbox', { name: 'Select web-09' })).toBeVisible();
    expect(errors).toEqual([]);

    // The next dialog can be dismissed again.
    await page.getByRole('button', { name: 'Add Host', exact: true }).first().click();
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(dialog(page)).toHaveCount(0);
  });

  // T-MODAL-09: Leaving the page during a save does not break the interface
  //
  // The page shortcuts work in a dialog, so the form can go away under a save
  // that Escape cannot dismiss.
  test('T-MODAL-09: a host save survives a page change', async ({ page }) => {
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await loadApp(page, '/fleet');
    await openHostForm(page);
    await page.evaluate(() => {
      window.__mockLatency = { save_remote_host: 1000 };
      const { core } = window.__TAURI__;
      const invoke = core.invoke;
      core.invoke = (cmd, args) => {
        const reply = invoke(cmd, args);
        if (cmd === 'list_remote_hosts') window.__reloadAfterSave = reply;
        return reply;
      };
    });

    await dialog(page).getByRole('button', { name: 'Save', exact: true }).click();
    await expect(dialog(page)).toBeFocused();
    await page.keyboard.press('Control+1');
    await expect(page.getByRole('heading', { name: 'Dashboard', level: 1 })).toBeVisible();

    await page.waitForFunction(() => window.__reloadAfterSave !== undefined);
    await page.evaluate(async () => {
      await window.__reloadAfterSave;
      // One more task, so that whatever the save does with the reply has run.
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(errors).toEqual([]);
  });
});
