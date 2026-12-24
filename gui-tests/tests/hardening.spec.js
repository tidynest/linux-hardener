// =============================================================================
// HARDENING TESTS - Configure (T-CONF-01..10) + History (T-HIST-01..06,
// T-HIST-11..16) + Apply (T-APPLY-01..04) + Divergence (T-DIVG-01..05, of
// which T-DIVG-03 runs once per viewport width, so 5 ids over 6 tests)
// =============================================================================

const { test, expect } = require('@playwright/test');
const {
  loadApp,
  runScan,
  commandCount,
  runApply,
  runRollback,
  takeScreenshot,
} = require('./helpers');

// ---------------------------------------------------------------------------
// CONFIGURE SECTION
// ---------------------------------------------------------------------------

// The protection levels are a named radiogroup and the plugins a named group of
// checkboxes, so both are reached by role rather than by `input[value=...]` and
// `.plugin-grid`, neither of which survived the redesign.
const level = (page, name) =>
  page.getByRole('radiogroup', { name: 'Protection level' })
    .getByRole('radio', { name, exact: true });

const plugins = (page) => page.getByRole('group', { name: 'Plugin areas' });
const pluginBoxes = (page) => plugins(page).getByRole('checkbox');

const checkedPluginCount = async (page) => {
  const boxes = pluginBoxes(page);
  const states = await Promise.all(
    Array.from({ length: await boxes.count() }, (_, i) => boxes.nth(i).isChecked()),
  );
  return states.filter(Boolean).length;
};

test.describe('Configure', () => {
  test.beforeEach(async ({ page }) => {
    await loadApp(page, '/hardening');
  });

  // T-CONF-01: Page loads with heading
  test('T-CONF-01: page loads with System Hardening heading', async ({ page }) => {
    await expect(page.getByRole('heading', { name: 'System Hardening' })).toBeVisible();
  });

  // T-CONF-02: The protection levels on offer
  //
  // There are four, not three: the redesign added Custom, which is what a
  // manual plugin change now selects. Reached through the radiogroup rather
  // than `input[value=...]`, so the test reads what an operator is offered.
  test('T-CONF-02: four protection levels are offered', async ({ page }) => {
    const levels = page.getByRole('radiogroup', { name: 'Protection level' });
    await expect(levels.getByRole('radio')).toHaveCount(4);
    for (const level of ['Baseline', 'Secure', 'High', 'Custom']) {
      await expect(levels.getByRole('radio', { name: level, exact: true })).toBeVisible();
    }
  });

  // T-CONF-03: Nine plugin areas present
  test('T-CONF-03: nine plugin areas with correct names', async ({ page }) => {
    await expect(pluginBoxes(page)).toHaveCount(9);
    for (const name of [
      'Kernel Hardening', 'SSH Hardening', 'Firewall', 'PAM Authentication',
      'Service Minimisation', 'Audit Rules', 'File Permissions', 'MAC System',
      'Patch Latency',
    ]) {
      await expect(plugins(page).getByRole('checkbox', { name, exact: true })).toBeVisible();
    }
  });

  // T-CONF-04: Secure profile (default) - 5 plugins on, 3 off
  test('T-CONF-04: Secure profile enables kernel, ssh, firewall, pam, services', async ({ page }) => {
    await expect(level(page, 'Secure')).toBeChecked();
    expect(await checkedPluginCount(page)).toBe(5);
  });

  // T-CONF-05: Baseline profile - only ssh and firewall
  test('T-CONF-05: Baseline profile enables only ssh and firewall', async ({ page }) => {
    await level(page, 'Baseline').check();
    expect(await checkedPluginCount(page)).toBe(2);
  });

  // T-CONF-06: High profile - all 9 on
  test('T-CONF-06: High profile enables all 9 plugins', async ({ page }) => {
    await level(page, 'High').check();
    expect(await checkedPluginCount(page)).toBe(9);
  });

  // T-CONF-07: A manual change moves the profile to Custom
  //
  // The old name said "deselects profile radios", and its comment admitted it
  // did not know whether the radio cleared, so it asserted only that the count
  // went from 5 to 6. That holds equally if the profile silently stayed on
  // Secure while no longer describing the selection, which is the thing worth
  // catching. Custom exists to represent this state, so it is what is checked.
  test('T-CONF-07: manually toggling a plugin selects Custom', async ({ page }) => {
    await expect(level(page, 'Secure')).toBeChecked();
    await plugins(page).getByRole('checkbox', { name: 'Audit Rules', exact: true }).check();
    expect(await checkedPluginCount(page)).toBe(6);
    await expect(level(page, 'Custom')).toBeChecked();
  });

  // T-CONF-08: Preview button visible and enabled
  test('T-CONF-08: Preview Changes button is visible', async ({ page }) => {
    const btn = page.getByRole('button', { name: /Preview Changes/i });
    await expect(btn).toBeVisible();
    await expect(btn).toBeEnabled();
  });

  // T-CONF-09: Click Preview shows the estimated changes
  //
  // The preview replaces the configure panel rather than opening a
  // `.preview-panel` beside it: a per-plugin breakdown of change counts, a
  // confirmation to tick, and an Apply naming the total. Apply being disabled
  // until the box is ticked is the safety property worth pinning here, since a
  // preview that could apply without acknowledgement is the failure that
  // matters.
  test('T-CONF-09: clicking Preview shows the estimated changes', async ({ page }) => {
    await page.getByRole('button', { name: /Preview Changes/i }).click();
    const apply = page.getByRole('button', { name: /Apply \d+ Changes/ });
    await expect(apply).toBeVisible({ timeout: 10000 });
    await expect(apply).toBeDisabled();
    await expect(page.getByText(/\d+ changes/).first()).toBeVisible();
  });

  // T-CONF-10: Cancel returns to the configure panel
  test('T-CONF-10: Cancel returns to the configure panel', async ({ page }) => {
    await page.getByRole('button', { name: /Preview Changes/i }).click();
    await expect(page.getByRole('button', { name: /Apply \d+ Changes/ }))
      .toBeVisible({ timeout: 10000 });
    await page.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(page.getByRole('radiogroup', { name: 'Protection level' })).toBeVisible();
  });

  // The config picker sits inside the "Advanced (optional)" disclosure, which
  // is shut on load. Typing commits on blur, so the two tests below move focus
  // rather than pressing anything.
  const openAdvanced = async (page) => {
    await page.getByText('Advanced (optional)').click();
    return page.locator('.config-file-input');
  };

  // T-CONF-11: A valid config the escalating commands will not read says so
  //
  // One picked path feeds five commands under two rules. `run_scan` and
  // `run_apply_dry_run` take any .toml outside a deny list; `run_apply` and
  // `run_deep_scan` hand the file to root and take it only from
  // /etc/linux-hardener/ or ~/.config/linux-hardener/. Until 2026-08-27 a
  // config in the operator's own documents validated, summarised, scanned and
  // previewed its changes, and only Apply refused it.
  //
  // The status line must still say Valid. A warning that arrived by marking the
  // file invalid would be a different and wrong answer, and asserting only the
  // note would pass on it.
  test('T-CONF-11: a config outside the trusted directories says which buttons will read it', async ({ page }) => {
    const input = await openAdvanced(page);
    await input.fill('/home/user/Documents/hardening.toml');
    await input.blur();

    await expect(page.locator('.config-status.config-valid')).toBeVisible({ timeout: 10000 });
    const note = page.locator('.config-apply-note');
    await expect(note).toBeVisible();
    await expect(note).toContainText('Apply and deep scan will not');
    await expect(note).toContainText('/etc/linux-hardener/');
  });

  // T-CONF-12: The same card is silent for a config every command accepts
  //
  // The other direction, and the one that stops T-CONF-11 passing on a note
  // rendered unconditionally.
  test('T-CONF-12: no note for a config in a directory apply accepts', async ({ page }) => {
    const input = await openAdvanced(page);
    await input.fill('/home/user/.config/linux-hardener/config.toml');
    await input.blur();

    await expect(page.locator('.config-status.config-valid')).toBeVisible({ timeout: 10000 });
    await expect(page.locator('.config-apply-note')).toHaveCount(0);
  });
});

// A file dialog that will not open used to write to the browser console and
// set no signal, so the card was unchanged and the press read as a dead
// button. Its own describe block because the failure is injected through the
// URL, which `loadApp` takes as a query and the block above does not pass.
// A preview that stages nothing is not automatically good news. It means
// either everything is compliant, or an area could not produce an estimate at
// all. `?preview_mode=blocked` reaches the second, which the default fixture
// cannot: it stages changes, so the zero-change summary was unreachable and
// went unasserted while claiming the host was compliant.
//
// Reported from a real host on v1.6.0: a privileged scan showed nine findings
// and the preview beneath it said everything was already compliant.
test.describe('Configure preview, nothing stageable', () => {
  test.beforeEach(async ({ page }) => {
    await loadApp(page, '/hardening', 'preview_mode=blocked');
    await page.getByRole('button', { name: /Preview Changes/i }).click();
  });

  // T-CONF-14: the summary must not call a blocked selection compliant.
  test('T-CONF-14: a blocked preview is not called compliant', async ({ page }) => {
    const box = page.locator('.review-confirm-box');
    await expect(box).toBeVisible({ timeout: 10000 });
    await expect(box).not.toContainText('already compliant');
  });

  // T-CONF-15: and it says how much of the selection to go and look at, so the
  // operator is not left expanding every area to find the one that failed.
  test('T-CONF-15: a blocked preview names how many areas reported problems', async ({ page }) => {
    const box = page.locator('.review-confirm-box');
    await expect(box).toBeVisible({ timeout: 10000 });
    await expect(box).toContainText('not a clean bill of health');
    await expect(box).toContainText('1 area');
    // And that privilege is no longer the explanation: the preview escalates
    // through the same channel Apply does (2026-08-30), so a blocked estimate
    // is a condition of the host. Asserted here rather than as its own case,
    // so the suite size does not move for one more sentence in a banner two
    // cases already reach.
    await expect(box).toContainText('already ran with the elevated privileges Apply will use');
    await expect(box).toContainText('condition of the host itself');
  });
});

// The preview's polkit prompt can be dismissed, and dismissing it is a choice
// rather than a failure. The arm exists because the preview moved onto the
// pkexec channel (2026-08-30), which made the prompt reachable at all.
test.describe('Configure preview, prompt dismissed', () => {
  // T-CONF-16: a cancelled password prompt returns to the selection, not an error
  test('T-CONF-16: dismissing the preview password prompt returns to the selection, not an error', async ({ page }) => {
    await loadApp(page, '/hardening', 'error_mode=authCancel');
    await page.getByRole('button', { name: /Preview Changes/i }).click();

    // The wizard comes back to the selection view, with the preview action
    // usable again. Retried first, so the banner assertion below reads a
    // settled state rather than a not-yet-started one.
    const previewButton = page.getByRole('button', { name: /Preview Changes/i });
    await expect(previewButton).toBeVisible({ timeout: 10000 });
    await expect(previewButton).toBeEnabled();

    // A dismissed prompt is not a failure, so nothing may render a banner
    // claiming one.
    await expect(page.locator('.error-banner')).toHaveCount(0);
  });
});

test.describe('Configure config picker, dialog failure', () => {
  // T-CONF-13: Browse failing is reported, and names what the operator can do
  test('T-CONF-13: a file chooser that cannot open says so', async ({ page }) => {
    await loadApp(page, '/hardening', 'error_mode=configPick');
    await page.getByText('Advanced (optional)').click();

    await page.getByRole('button', { name: 'Browse' }).click();

    const status = page.locator('.config-status.config-invalid');
    await expect(status).toBeVisible({ timeout: 10000 });
    await expect(status).toContainText('file chooser could not open');
    // The text field is the way round it, and a message that only reports
    // leaves the operator guessing that.
    await expect(status).toContainText('Type the path in the field instead');
  });
});

// ---------------------------------------------------------------------------
// HISTORY SECTION
// ---------------------------------------------------------------------------

const rollbackButtons = (page) => page.getByRole('button', { name: 'Roll back' });

test.describe('History', () => {
  test.beforeEach(async ({ page }) => {
    await loadApp(page, '/hardening');
    // Switch to History tab (TabBar uses role="tab")
    await page.getByRole('tab', { name: 'History' }).click();
  });

  // T-HIST-01: History section visible
  test('T-HIST-01: History section is visible after tab switch', async ({ page }) => {
    await expect(page.locator('.history-section')).toBeVisible();
  });

  // T-HIST-11: the note is absent when every source was read
  //
  // This is the half that can rot. A note rendered unconditionally passes any
  // presence-only assertion, so the negative case is what proves the flag is
  // actually consulted.
  //
  // The rollback-button count comes first and is load-bearing, not decoration.
  // An absence assertion is satisfied by its first poll and never retries, so
  // on its own `toHaveCount(0)` is equally green when the app never hydrated,
  // the tab click missed, the route was wrong, the class was renamed, or
  // get_checkpoints rejected. Anchoring on rows that only exist once the
  // command resolved turns "no note" into "the flag was consulted and false".
  test('T-HIST-11: no source note when every checkpoint source was read', async ({ page }) => {
    await expect(rollbackButtons(page)).toHaveCount(3);
    await expect(page.locator('.checkpoint-source-note')).toHaveCount(0);
  });

  // T-HIST-12: the note appears, and names the remedy, when a source was not
  test('T-HIST-12: an unreadable source is named, with the command that shows it', async ({ page }) => {
    await loadApp(page, '/hardening', 'checkpoint_source=unreadable');
    await page.getByRole('tab', { name: 'History' }).click();

    const note = page.locator('.checkpoint-source-note');
    await expect(note).toBeVisible();
    await expect(note).toContainText('/var/lib/linux-hardener/checkpoints.db');
    await expect(note).toContainText('sudo hardener checkpoint list');
    // The rows still render: the note explains a gap, it does not replace the list.
    await expect(rollbackButtons(page)).toHaveCount(3);

    // The note is announced, not merely rendered. It appears after
    // get_checkpoints resolves, so a screen reader is told about it only if a
    // live region was already in the DOM to receive it; a region that mounts
    // with its content is not reliably read. Asserted as an ancestor rather
    // than on the note itself, because moving the attributes onto the note
    // would satisfy `toHaveAttribute` while reintroducing exactly the bug.
    const region = page.locator('[role="status"]', { has: page.locator('.checkpoint-source-note') });
    await expect(region).toHaveCount(1);
    await expect(region).toHaveAttribute('aria-live', 'polite');
  });

  // T-HIST-13: both verification states render, on every row
  //
  // SAM-032 asked for verification status "in the checkpoint list", and the
  // backend has computed it on every load since 8d2abc1d. The hand-written
  // frontend mirror had no field to receive it, so it was discarded every
  // time (#157) and no screenshot could show what was missing.
  //
  // Asserting BOTH labels is the point. A row silent when verified leaves
  // "checked and it passed" indistinguishable from "never checked", which is
  // the same ambiguity the #156 source note exists to remove.
  //
  // Counts rather than one node's visibility: the fixture is two verified and
  // one not, so 2 + 1 is a claim an all-verified fixture could not have made
  // however the component behaved. The rollback-button count leads for the
  // reason given at T-HIST-11 - it anchors the assertions on rows that exist
  // only once get_checkpoints resolved.
  test('T-HIST-13: every checkpoint row states whether its signature verified', async ({ page }) => {
    await expect(rollbackButtons(page)).toHaveCount(3);
    await expect(page.locator('.timeline-verify-ok')).toHaveCount(2);
    await expect(page.locator('.timeline-verify-bad')).toHaveCount(1);
    await expect(page.locator('.timeline-verify-bad')).toHaveText('Unverified');
  });

  // T-HIST-14: a checkpoint of another host is withheld, and said to be
  //
  // `batch apply --execute` runs unprivileged and writes every remote host's
  // pre-apply checkpoints into the local user database, which is the first
  // source `get_checkpoints` reads. Listing them offered another machine's
  // files as this machine's restore points, and the red button beside each one
  // could only ever fail. They are withheld now, so what this asserts is the
  // sentence that stops the withholding being silent: a list that shrank
  // without a word is the same defect facing the other way.
  //
  // The count comes from the backend, not from the rows, precisely because
  // there are no rows to count. `checkpoint_source=other_host` is the only
  // fixture that raises it.
  test('T-HIST-14: checkpoints belonging to another host are named, not dropped in silence', async ({ page }) => {
    await loadApp(page, '/hardening', 'checkpoint_source=other_host');
    await page.getByRole('tab', { name: 'History' }).click();

    const note = page.locator('.checkpoint-source-note');
    await expect(note).toBeVisible();
    await expect(note).toContainText('3 checkpoint(s)');
    await expect(note).toContainText('hardener batch rollback');

    // Announced, not merely rendered, for the reason T-HIST-12 spells out.
    const region = page.locator('[role="status"]', { has: page.locator('.checkpoint-source-note') });
    await expect(region).toHaveCount(1);
    await expect(region).toHaveAttribute('aria-live', 'polite');
  });

  // T-HIST-15: pressing Details on a checkpoint that cannot be read says so
  //
  // The expander rendered on an `Option<CheckpointDetail>` and dropped the
  // error, so a failed read left the panel shut: the press did nothing an
  // operator could see and the reason went to a browser console they have no
  // way to open. A unit test on the wording cannot see that, because the
  // wording was never reached.
  //
  // Asserts the second half of the sentence as well as the first. A heading
  // that only reports the failure invites the conclusion that the checkpoint
  // is unusable, and it is not: the restore reads the checkpoint itself.
  test('T-HIST-15: a checkpoint whose detail cannot be read opens and says why', async ({ page }) => {
    await loadApp(page, '/hardening', 'checkpoint_source=detail_denied');
    await page.getByRole('tab', { name: 'History' }).click();

    await page.getByRole('button', { name: 'Details' }).first().click();

    const detail = page.locator('.timeline-detail');
    await expect(detail).toBeVisible();
    await expect(detail).toContainText('could not be read');
    await expect(detail).toContainText('Rolling it back is unaffected');
    // No file list and no copy button: there is nothing to list or copy.
    await expect(page.locator('.detail-file-list')).toHaveCount(0);
  });

  // T-HIST-02: The checkpoints, grouped by the day they were taken
  //
  // There is no checkpoints table. The redesign groups checkpoints under a
  // date, each carrying its name, time, the user who took it, and its three
  // actions, so the ID/Name/Created/Actions columns this asserted are gone
  // along with the table that held them.
  test('T-HIST-02: the three checkpoints are listed with their detail', async ({ page }) => {
    await expect(rollbackButtons(page)).toHaveCount(3);
    await expect(page.getByText('Pre-hardening checkpoint')).toBeVisible();
    await expect(page.getByText('Latest')).toBeVisible();
  });

  // T-HIST-03: Rollback button present per checkpoint
  test('T-HIST-03: rollback button present per checkpoint', async ({ page }) => {
    await expect(rollbackButtons(page)).toHaveCount(3);
  });

  // T-HIST-04: Refresh button triggers checkpoint reload
  test('T-HIST-04: refresh button triggers checkpoint reload', async ({ page }) => {
    const btn = page.getByRole('button', { name: /Refresh/i });
    await expect(btn).toBeVisible();
    await btn.click();
    await expect(rollbackButtons(page)).toHaveCount(3);
  });

  // T-HIST-05: Creating a checkpoint needs a name
  //
  // This asserted an "No apply operations yet" empty state in an apply-results
  // summary. That section is not in History any more: the panel shows
  // checkpoints and nothing else. Rather than drop the slot, it covers the one
  // ungated control the panel does have, whose disabled state is the only
  // thing stopping a nameless checkpoint being created.
  test('T-HIST-05: Create Checkpoint is disabled until the name is given', async ({ page }) => {
    const create = page.getByRole('button', { name: 'Create Checkpoint' });
    await expect(create).toBeDisabled();
    await page.getByRole('textbox', { name: 'Checkpoint name...' }).fill('Before the change');
    await expect(create).toBeEnabled();
  });

  // T-HIST-06: An apply cannot proceed without acknowledgement
  //
  // The flow changed shape. There is no "Confirm & Apply": a preview is
  // acknowledged by ticking "I understand this can affect how I log in...",
  // and only then does "Apply N Changes" become usable. The old test waited on
  // a `.preview-panel` that no longer exists and so never reached an apply at
  // all, which is why no artefact in this repository shows what a completed
  // apply looks like.
  //
  // What is asserted is the gate, which is the part worth protecting and which
  // can be checked from here. The result the apply produces is deliberately
  // not asserted: nothing has ever observed it, and a guess would be the kind
  // of assertion that passes without covering anything.
  test('T-HIST-06: apply is gated on acknowledging the warning', async ({ page }) => {
    await page.getByRole('tab', { name: 'Configure' }).click();
    await page.getByRole('button', { name: /Preview Changes/i }).click();

    const apply = page.getByRole('button', { name: /Apply \d+ Changes/ });
    await expect(apply).toBeVisible({ timeout: 10000 });
    await expect(apply).toBeDisabled();

    await page.getByText(/I understand this can affect/).click();
    await expect(apply).toBeEnabled();
  });

  // T-HIST-16: An apply refreshes the checkpoint list, clearing its result does not
  //
  // The final Refresh is what lets "did not reload" be asserted without a
  // timed wait. Its call comes after any the Done press would have caused, so
  // a reload on clearing makes the count 4 rather than 3.
  test('T-HIST-16: an apply refreshes the checkpoints, Done does not', async ({ page }) => {
    const checkpointCalls = () => commandCount(page, 'get_checkpoints');
    await expect(rollbackButtons(page)).toHaveCount(3);
    expect(await checkpointCalls()).toBe(1);

    await runApply(page);
    await expect(page.locator('.done-panel')).toBeVisible({ timeout: 15000 });
    await expect.poll(checkpointCalls).toBe(2);

    await page.getByRole('button', { name: 'Done', exact: true }).click();
    await expect(page.locator('.done-panel')).toHaveCount(0);
    await page.getByRole('tab', { name: 'History' }).click();
    await page.getByRole('button', { name: /Refresh/i }).click();
    await expect.poll(checkpointCalls).toBe(3);
    await expect(rollbackButtons(page)).toHaveCount(3);
  });
});

// ---------------------------------------------------------------------------
// APPLY RESULTS (T-APPLY-01..05)
// ---------------------------------------------------------------------------

// Issue #136. Until these, nothing in this repository had ever observed what a
// completed apply produces: T-HIST-06 asserts the gate and stops at it.
//
// The reason that was safe to leave, and the reason it stopped being safe, is
// the fixture. The default APPLY_RESULTS is three changes, all successful, so
// `applied_change_count()` and `apply_changes.len()` are both 3 and any
// assertion on the count passes under either implementation. `?apply_mode=mixed`
// selects a fixture where they differ: seven entries, three genuinely applied.
// That divergence is what makes the assertions below capable of failing.
//
// Why this matters more than the usual test: the renderers have a standing rule
// to use `applied_change_count()` and `is_skipped()` rather than
// `apply_changes.len()`. Breaking it does not crash, does not empty a view and
// does not fail any other test. It reports more success than occurred, which is
// the worst available failure for a hardening tool.

// Runs an apply to completion and returns once a result panel is on screen.
// The preview, the acknowledgement and the apply are one sequence because no
// test wants any prefix of it.
test.describe('Apply results', () => {
  // T-APPLY-01: The success path renders the done panel and its own totals
  //
  // The default fixture applies 2 kernel settings and 1 SSH setting, so the
  // count is the sum across areas and the area count excludes any area that
  // changed nothing.
  test('T-APPLY-01: a fully successful apply reports its settings and areas', async ({ page }) => {
    await loadApp(page, '/hardening');
    await runApply(page);

    const done = page.locator('.done-panel');
    await expect(done).toBeVisible({ timeout: 15000 });
    await expect(done.locator('.done-summary-line'))
      .toHaveText('3 settings applied across 2 areas');
    await expect(page.locator('.partial-panel')).toHaveCount(0);
  });

  // T-APPLY-02: The count is of settings applied, not of entries returned
  //
  // This is the assertion the issue was filed for. The mixed fixture returns
  // seven entries: three genuinely applied, two failed, one skipped no-op and
  // one checkpoint. A renderer counting `apply_changes.len()` reports 7; one
  // following the rule reports 3. The denominator is 5, being what was meant
  // to change, which deliberately excludes the skip and the checkpoint rather
  // than inflating the total with work nobody asked for.
  test('T-APPLY-02: the mixed apply counts settings applied, not entries returned', async ({ page }) => {
    await loadApp(page, '/hardening', 'apply_mode=mixed');
    await runApply(page);

    const partial = page.locator('.partial-panel');
    await expect(partial).toBeVisible({ timeout: 15000 });
    await expect(partial.locator('.partial-heading-text'))
      .toHaveText('3 of 5 settings applied. Firewall failed, PAM needs a manual step.');
    await expect(partial.locator('.partial-heading-text')).not.toContainText('7');
  });

  // T-APPLY-03: Each area reports its own outcome, and the four differ
  //
  // The classifier's precedence is the part worth pinning. Firewall applied one
  // rule and failed another, and must read as failed rather than applied: an
  // area that did some real work and still failed is a failure. PAM's error is
  // the sole entry in MANUAL_ACTION_MARKERS, so it is a manual step rather than
  // a failure, and a genuine failure would have dominated it had both been
  // present. MAC did nothing applicable, which is not a failure and must not
  // read as one.
  test('T-APPLY-03: each area reports its own outcome', async ({ page }) => {
    await loadApp(page, '/hardening', 'apply_mode=mixed');
    await runApply(page);

    const rows = page.locator('.partial-panel .partial-row');
    await expect(rows).toHaveCount(4);

    await expect(rows.filter({ hasText: 'Kernel Hardening' })).toContainText('2 applied');

    // Applied one rule, failed another. The badge must be the failure, and the
    // row must not claim the success it did have.
    const firewall = rows.filter({ hasText: 'Firewall' });
    await expect(firewall.locator('.partial-row-badge')).toHaveText('Failed');
    await expect(firewall).not.toContainText('applied');
    await expect(firewall.getByRole('button', { name: 'Retry' })).toBeVisible();

    await expect(rows.filter({ hasText: 'PAM Authentication' }).locator('.partial-row-badge'))
      .toHaveText('Manual step');

    await expect(rows.filter({ hasText: 'MAC System' }))
      .toContainText('Skipped: No MAC system present');
  });

  // T-APPLY-04: A skipped area is never counted as hardened
  //
  // The narrow case behind the wide one. MAC returned a single Skipped entry
  // and the kernel's checkpoint entry is bookkeeping; neither is a setting
  // applied. If either were ever counted, the header's first number would rise
  // and this assertion is what notices.
  test('T-APPLY-04: skipped and checkpoint entries are not counted as applied', async ({ page }) => {
    await loadApp(page, '/hardening', 'apply_mode=mixed');
    await runApply(page);

    const heading = page.locator('.partial-panel .partial-heading-text');
    await expect(heading).toBeVisible({ timeout: 15000 });
    await expect(heading).toContainText('3 of 5');
    // 4 would mean the skip was counted, 5 the checkpoint as well.
    await expect(heading).not.toContainText('4 of');
    await expect(heading).not.toContainText('5 of 5');
  });

  // T-APPLY-05: The scan offered after an apply and the shortcut lock each other out
  //
  // Both start the same plain scan. The strip did not mark its own as running
  // and did not look for another, so either one could start beside the other.
  test('T-APPLY-05: the scan after an apply never overlaps another', async ({ page }) => {
    await loadApp(page, '/hardening');
    await runApply(page);
    const scan = page.locator('.done-panel').getByRole('button', { name: 'Run Security Scan' });
    await expect(scan).toBeEnabled({ timeout: 15000 });
    const scans = () => commandCount(page, 'run_scan');
    const before = await scans();
    await page.evaluate(() => {
      window.__mockLatency = { run_scan: 2000 };
    });

    await page.keyboard.press('Control+Shift+S');
    await expect(scan).toBeDisabled();
    await expect(scan).toBeEnabled({ timeout: 10000 });
    expect(await scans()).toBe(before + 1);

    await scan.click();
    await expect(page.locator('.posture-activity')).toHaveText('Scanning...');
    // Moves focus off the button, which is disabled now.
    await page.locator('.done-summary-line').click();
    await page.keyboard.press('Control+Shift+S');
    await expect(scan).toBeEnabled({ timeout: 10000 });
    expect(await scans()).toBe(before + 2);
  });
});

// ---------------------------------------------------------------------------
// ROLLBACK MODAL: THE DIVERGENCE SECTION (#143)
// ---------------------------------------------------------------------------
//
// This section shipped on reading alone. No test rendered it and the mock
// carried no divergence rows, so it had never been drawn with data at any
// width. The fixture is the part that decides whether any of this is testable,
// and it now carries the real shapes: a sysctl key and an absolute path, both
// unbreakable, beside sentences of the length the kernel probe actually emits.

test.describe('Rollback modal divergences', () => {
  test.beforeEach(async ({ page }) => {
    await loadApp(page, '/hardening');
    await runRollback(page);
  });

  test('T-DIVG-01: both divergence states render, labelled apart', async ({ page }) => {
    const rows = page.locator('.rollback-divergence');
    await expect(rows).toHaveCount(2);
    // The two states ask an operator to do different things, so a render that
    // showed them identically would be a defect even with both rows present.
    //
    // The fixture's accept_source_route row is Diverged AND expected (#152),
    // so it renders second, under "Expected, by design:". The sysctl.d row
    // is Unverifiable and unmarked, so it renders first, under "Still
    // diverged:". Order follows the fixture's classification, not the array
    // index the mock lists them in.
    await expect(rows.nth(0)).toContainText('could not check');
    await expect(rows.nth(1)).toContainText('diverged');
    await expect(rows.nth(0)).toContainText('/usr/lib/sysctl.d/50-default.conf');
    await expect(rows.nth(1)).toContainText('net.ipv4.conf.all.accept_source_route');
  });

  // A measured disagreement and a probe that could not answer ask an operator
  // to do different things, and the first render coloured them identically.
  // Computed colour rather than class name: the class could be present with the
  // rule missing, which is what a stylesheet regression looks like.
  test('T-DIVG-04: the two states are not coloured the same', async ({ page }) => {
    const colours = await page.evaluate(() =>
      Array.from(document.querySelectorAll('.rollback-divergence .divergence-detail')).map(
        (el) => getComputedStyle(el).color,
      ),
    );
    expect(colours).toHaveLength(2);
    expect(colours[0]).not.toBe(colours[1]);
  });

  test('T-DIVG-02: the sentence is shown in full, not clipped away', async ({ page }) => {
    // A row that hid its detail would pass an overflow check trivially, so the
    // text is asserted present before the geometry below is asked about.
    //
    // Scoped to .rollback-divergence-expected rather than
    // .rollback-divergence: this sentence belongs to the accept_source_route
    // row, which is the expected one (#152), and .rollback-divergence alone
    // would match whichever row the sort put first, not this one by name.
    await expect(page.locator('.rollback-divergence-expected').first()).toContainText(
      'the rollback restored files and reloaded them without changing /proc/sys',
    );
  });

  // #152: the reason a plugin gave for an expected row is the one thing the
  // desktop surface adds over the CLI's own text, and nothing pinned it
  // before this. Both headings are asserted too, since a render that dropped
  // either one would still pass every other test in this file.
  test('T-DIVG-05: both headings render and the expected reason is shown', async ({ page }) => {
    await expect(page.getByText('Still diverged:')).toBeVisible();
    await expect(page.getByText('Expected, by design:')).toBeVisible();
    await expect(page.locator('.divergence-reason')).toContainText(
      'a rollback restores files and reloads them and never writes /proc/sys',
    );
  });

  // The defect the issue predicted, asked as geometry rather than as
  // appearance. A flex item's `min-width: auto` floors it at min-content, and
  // an unbreakable 38-character key has a min-content width no container can
  // be narrower than: the row overflows instead of wrapping.
  for (const [label, width] of [['wide', 1280], ['narrow', 420]]) {
    test(`T-DIVG-03-${label}: no row overflows the list at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      // Awaited so the assertion below reads a settled layout rather than one
      // mid-resize.
      await expect(page.locator('.rollback-divergence').first()).toBeVisible();

      const overflow = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('.rollback-divergence'));
        const list = rows[0].closest('.rollback-file-list');
        return rows.map((r) => r.scrollWidth - list.clientWidth);
      });

      // Measured against the list that clips them rather than against the row
      // itself: a row is as wide as its content, and comparing a thing to
      // itself is the check that cannot fail.
      for (const o of overflow) {
        expect(o).toBeLessThanOrEqual(1);
      }

      // The fault the horizontal check missed, and the reason #143 asked for a
      // render rather than an assertion. The first pass proved no row was
      // WIDER than the list and would have called the layout fine; the
      // screenshot showed the last sentence cut mid-word, because the shared
      // list caps at 14rem and two sentences exceed it. Asked as "is this list
      // scrollable at all": nothing may be hidden inside a box inside a box,
      // the modal does the scrolling.
      const clipped = await page.evaluate(() => {
        const list = document.querySelector('.rollback-divergence-list');
        return list.scrollHeight - list.clientHeight;
      });
      expect(clipped).toBeLessThanOrEqual(1);

      // The artefact #143 actually asked for. The assertion above answers the
      // overflow question objectively and answers nothing about hierarchy or
      // spacing, which is the half of "whatever the render shows" that only a
      // person looking at it can judge. Captured at both sizes, because a row
      // can read well at one width and badly at the other.
      await takeScreenshot(page, `rollback-divergences_${label}`);
    });
  }
});
