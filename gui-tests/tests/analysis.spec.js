// =============================================================================
// ANALYSIS TESTS - Findings (T-FIND-01..20) + Compliance (T-COMP-01..12)
// + Exceptions (T-EXC-01..05)
// =============================================================================

const { test, expect } = require('@playwright/test');
const { loadApp, runScan, commandCount } = require('./helpers');

// ---------------------------------------------------------------------------
// FINDINGS TAB
// ---------------------------------------------------------------------------

test.describe('Findings', () => {
  test.beforeEach(async ({ page }) => {
    await loadApp(page, '/analysis');
  });

  // T-FIND-01: Page loads with heading and Findings tab selected
  //
  // The heading is 'Analysis'; the redesign dropped the 'Security' prefix. The
  // selected tab is read from aria-selected rather than a `tab-active` class:
  // the attribute is what a screen reader and the browser act on, so it is the
  // thing that is actually wrong if it stops being set.
  test('T-FIND-01: page loads with the Analysis heading', async ({ page }) => {
    await expect(page.getByRole('heading', { name: 'Analysis', level: 1 })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Findings' }))
      .toHaveAttribute('aria-selected', 'true');
  });

  // T-FIND-02: Empty state before scan
  test('T-FIND-02: shows "No findings yet" before scan', async ({ page }) => {
    await expect(page.locator('#panel-findings .empty-state-title')).toContainText('No findings yet');
  });

  // T-FIND-03: Scan button visible in header
  test('T-FIND-03: Run Security Scan button visible', async ({ page }) => {
    const btn = page.getByRole('button', { name: /Run Security Scan/i });
    await expect(btn).toBeVisible();
  });

  // T-FIND-04: Clicking scan populates findings table
  test('T-FIND-04: clicking scan populates findings table', async ({ page }) => {
    await runScan(page);
    const rows = page.locator('.finding-row');
    await expect(rows.first()).toBeVisible();
    const count = await rows.count();
    expect(count).toBeGreaterThan(0);
  });

  // T-FIND-05: Findings are grouped by severity
  //
  // This asserted a table with Severity, Category and Title columns. The
  // redesign has no findings table: findings are grouped under severity
  // headings, which the empty state announces in as many words ("Findings are
  // grouped by severity"). Repairing the column selectors would have pinned a
  // layout the interface deliberately stopped having, so the test now covers
  // the grouping that replaced it.
  test('T-FIND-05: findings are grouped by severity', async ({ page }) => {
    await runScan(page);
    const panel = page.getByRole('tabpanel', { name: 'Findings' });
    for (const severity of ['Critical', 'High', 'Medium']) {
      await expect(panel.getByText(severity, { exact: true })).toBeVisible();
    }
  });

  // T-FIND-06: Clicking a finding row shows detail panel
  test('T-FIND-06: clicking a finding row opens detail panel', async ({ page }) => {
    await runScan(page);
    await page.locator('.finding-row').first().click();
    await expect(page.locator('.finding-detail')).toBeVisible();
  });

  // T-FIND-07: An expanded finding shows its detail
  //
  // The detail is an inline expander below the finding, not a separate panel
  // with its own header: the title stays in the button that expands it, so
  // `.detail-header h2` describes markup that no longer exists.
  //
  // The remediation step count is asserted as a number. It previously read
  // `toHaveCount(await ...count())`, which compares the count against itself
  // and therefore passes for every value including zero, so the one assertion
  // covering remediation steps could not fail.
  test('T-FIND-07: an expanded finding shows its description and remediation', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: /ASLR not fully enabled/ }).click();
    const detail = page.locator('.finding-detail');
    await expect(detail).toBeVisible();
    await expect(detail).toContainText('Address Space Layout Randomisation');
    await expect(detail).toContainText('Remediation');
    await expect(detail.getByRole('listitem')).toHaveCount(2);
    await expect(detail.getByRole('link', { name: /Configure Fix/i })).toBeVisible();
  });

  // T-FIND-08: The expander closes the way it opened
  //
  // There is no close button. The finding's own button toggles, so collapsing
  // is a second click on the thing that expanded it. Asserted through the
  // detail's visibility rather than aria-expanded, because whether the
  // attribute is rendered at all in the collapsed state is a detail of the
  // component and not the behaviour under test.
  test('T-FIND-08: clicking an expanded finding collapses it', async ({ page }) => {
    await runScan(page);
    const finding = page.getByRole('button', { name: /ASLR not fully enabled/ });
    await finding.click();
    await expect(page.locator('.finding-detail')).toBeVisible();
    await finding.click();
    await expect(page.locator('.finding-detail')).not.toBeVisible();
  });

  // T-FIND-09: Finding count matches table rows
  test('T-FIND-09: finding count matches rows in table', async ({ page }) => {
    await runScan(page);
    const rows = page.locator('.finding-row');
    const count = await rows.count();
    // Mock has 8 total findings across 6 plugins
    expect(count).toBe(8);
  });

  // T-FIND-10: The Scan History tab
  //
  // This asserted a `.mini-security-score` on Analysis. The component is gone
  // from the interface entirely, not renamed: neither MiniSecurityScore nor
  // either of its classes appears anywhere in `crates/hardener-ui/src`, and
  // the page carries no score markup at all. The score lives on the Dashboard,
  // where T-DASH-04 and T-DASH-09 cover it.
  //
  // The test also never scanned, though its own comment said the component
  // appeared after a scan, so it was asserting a pending placeholder rather
  // than the thing it named.
  //
  // Repointed at the third tab, which nothing covered: Analysis has Findings,
  // Compliance and Scan History, and the first two have eighteen tests between
  // them while the third had none.
  test('T-FIND-10: the Scan History tab opens', async ({ page }) => {
    await page.getByRole('tab', { name: 'Scan History' }).click();
    await expect(page.getByRole('tab', { name: 'Scan History' }))
      .toHaveAttribute('aria-selected', 'true');
    await expect(page.getByRole('tabpanel', { name: 'Scan History' })).toBeVisible();
  });

  // T-FIND-12: The header subtitle names the last completed scan
  //
  // The Dashboard's twin is T-DASH-10, and both had the same hole: the fixture
  // claimed `status: 'completed'` while omitting `completed_at`, which is an
  // Option and so deserialised to None, and `last_scanned_label` correctly
  // reported never-scanned. This page fetches once on construction and again in
  // its scan handler, so the populated subtitle is there on load.
  test('T-FIND-12: header subtitle names the last completed scan', async ({ page }) => {
    await expect(page.locator('.header-subtitle')).toHaveText(/^Last scanned \S/);
  });

  // T-FIND-11: A declined exception is named on the finding it failed to cover
  //
  // Issue #133. The CLI has rendered this line since the three-state
  // ExceptionOutcome landed and the GUI rendered nothing, which left the
  // operator with no surface at all: someone editing the config file is at
  // least near the text they wrote, someone in the GUI is not.
  //
  // Asserted on the wording rather than the class, because the sentence is the
  // deliverable and it comes from `exception_declined_line` in hardener-types,
  // the same formatter the CLI calls. Asserting the class would pass while the
  // two surfaces said different things.
  //
  // The last two assertions are the ones that would catch the wrong fix. A
  // declined exception is live, so the finding keeps its real severity and
  // stays in its severity group; only an applied exception moves a finding
  // into Policy Exceptions and replaces its severity with the label.
  //
  // The fixture now also carries services-001 as a keyed, Applied finding
  // (added for T-EXC-04), so a 'Policy Exceptions' group is always present on
  // this fixture: asserting its absence from the whole panel no longer says
  // anything about ssh-001 in particular, since that group would exist
  // regardless of what happens to the declined finding under test. The
  // property this test proves is scoped to the group instead: the declined
  // finding is absent from the Policy Exceptions group specifically, and
  // present in its own severity group (Critical) instead.
  test('T-FIND-11: a declined exception says so in the finding detail', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: /Root login via SSH enabled/ }).click();
    const detail = page.locator('.finding-detail');
    await expect(detail).toContainText(
      "exception not applied: documents 'prohibit-password', host has 'yes'",
    );
    await expect(detail).toContainText('Break-glass access from the bastion');
    // The `has:` locators below are built from `page`, not from `panel`. A
    // panel-rooted inner locator carries the tabpanel role at the head of its
    // selector chain, and that chain is matched relative to each
    // `.finding-group` candidate, which contains no tabpanel: the filter then
    // matches no group at all. That is not a theoretical hazard. Written the
    // panel-rooted way, the Critical assertion failed against a build the
    // accessibility tree showed to be correct, and the Policy Exceptions
    // assertion beside it passed vacuously, because `toHaveCount(0)` is
    // satisfied by a filter that resolves to nothing.
    const panel = page.getByRole('tabpanel', { name: 'Findings' });
    const policyExceptionsGroup = panel.locator('.finding-group', {
      has: page.getByText('Policy Exceptions', { exact: true }),
    });
    // The absence assertion below can only mean something if the group it
    // searches exists. Without this line it passes whether the group is empty,
    // missing, or never matched.
    await expect(policyExceptionsGroup).toHaveCount(1);
    await expect(
      policyExceptionsGroup.getByRole('button', { name: 'Root login via SSH enabled' }),
    ).toHaveCount(0);
    const criticalGroup = panel.locator('.finding-group', {
      has: page.getByText('Critical', { exact: true }),
    });
    await expect(
      criticalGroup.getByRole('button', { name: 'Root login via SSH enabled' }),
    ).toBeVisible();
  });

  // The row-head locators below (here and in T-FIND-11 above) match on the
  // finding title alone, deliberately without `exact: true`. The row head's
  // accessible name is not the title on its own: it concatenates the title
  // with its category tag in the same element (`.finding-row-head` in
  // findings_tab.rs renders both spans as siblings inside the button), so an
  // exact match against the bare title would fail on a correct build. A
  // reviewer has already flagged the missing `exact: true` once as an
  // oversight; it is not one.
  //
  // T-EXC-01: A keyed finding with no exception offers the accept control
  //
  // 'Bluetooth service enabled' is the mock's own finding_title (services-002)
  // carrying finding_exception_key: 'bluetooth-service' with finding_exception
  // still NotConfigured, read from gui-tests/tauri-mock.js rather than assumed.
  test('T-EXC-01: a keyed finding offers Accept This Finding', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: 'Bluetooth service enabled' }).click();
    await expect(page.getByRole('button', { name: 'Accept This Finding', exact: true })).toBeVisible();
  });

  // T-EXC-02: The submit button stays disabled until a reason is typed.
  //
  // Reason is the evidence that makes this a documented deviation rather than
  // an unexplained gap, so an empty one cannot be submitted.
  test('T-EXC-02: Accept Finding is disabled without a reason', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: 'Bluetooth service enabled' }).click();
    await page.getByRole('button', { name: 'Accept This Finding', exact: true }).click();
    const submit = page.getByRole('button', { name: 'Accept Finding', exact: true });
    await expect(submit).toBeDisabled();
    await page.getByLabel('Reason').fill('laptop needs it');
    await expect(submit).toBeEnabled();
  });

  // T-EXC-03: Submitting patches the row in place, with no second scan.
  //
  // Scoped to the expanded row's own `.finding-detail`, and matched exactly.
  // Unscoped and substring-matched, 'POLICY EXCEPTION' also matches the
  // 'Policy Exceptions' group heading that renders once the fixture carries
  // any Applied exception (services-001, added for T-EXC-04): Playwright's
  // default text match is a case-insensitive substring, so the locator would
  // resolve to two elements and `toBeVisible()` would throw a strict-mode
  // violation instead of proving the accepted row now carries the label and
  // the typed reason.
  test('T-EXC-03: accepting a finding shows it as a policy exception', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: 'Bluetooth service enabled' }).click();
    await page.getByRole('button', { name: 'Accept This Finding', exact: true }).click();
    await page.getByLabel('Reason').fill('laptop needs it');
    await page.getByRole('button', { name: 'Accept Finding', exact: true }).click();
    const detail = page.locator('.finding-detail');
    await expect(detail.getByText('POLICY EXCEPTION', { exact: true })).toBeVisible();
    await expect(detail).toContainText('laptop needs it');
  });

  // T-EXC-04: An already-excepted finding offers removal instead.
  //
  // 'Unnecessary services running' is the mock's finding_title (services-001)
  // carrying finding_exception_key: 'unnecessary-services' with
  // finding_exception Applied, so the row starts already accepted.
  //
  // `exact: true` matters: without it a 'Remove Exception' locator also matches
  // a longer accessible name that happens to contain it.
  test('T-EXC-04: an excepted finding offers Remove Exception', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: 'Unnecessary services running' }).click();
    await expect(page.getByRole('button', { name: 'Remove Exception', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Accept This Finding', exact: true })).toHaveCount(0);
  });

  // T-EXC-05: A finding with no exception key offers no control at all.
  //
  // 'Password complexity not enforced' (pam-001) carries no
  // finding_exception_key at all in the mock, which deserialises to None.
  //
  // Asserted on the count rather than on visibility: a control that is present
  // and hidden is a different defect from one that was never rendered, and only
  // the second is correct here.
  test('T-EXC-05: a keyless finding offers no exception control', async ({ page }) => {
    await runScan(page);
    await page.getByRole('button', { name: 'Password complexity not enforced' }).click();
    await expect(page.getByRole('button', { name: 'Accept This Finding', exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Remove Exception', exact: true })).toHaveCount(0);
  });

  // T-FIND-13/14: a plugin that produced no result is named, not left silent.
  //
  // The fixture's inventory is 9 plugins and its scan covers 6, so audit, MAC
  // and patch latency are absent. That is exactly the state the notice exists for: a domain
  // nobody scanned shows no findings, which looks the same as a clean one.
  //
  // Asserted rather than screenshotted. The theme sweep captures this view and
  // captured it happily on every run before the notice existed, so a green
  // sweep says nothing about whether it renders.
  test('T-FIND-13: names the plugins that produced no result', async ({ page }) => {
    await runScan(page);
    const notice = page.locator('.findings-not-run');
    await expect(notice).toBeVisible();
    await expect(notice).toContainText('Audit Hardening');
    await expect(notice).toContainText('MAC Hardening');
    await expect(notice).toContainText('Patch Latency');
    await expect(notice).toContainText('3 of the 9');
  });

  // The green half. Before a scan every plugin is trivially absent, and saying
  // so under "No findings yet" would announce a gap where there is simply no
  // scan yet. Without this, a notice that fired unconditionally would pass the
  // test above.
  test('T-FIND-14: says nothing about missing plugins before a scan', async ({ page }) => {
    await expect(page.getByText('No findings yet')).toBeVisible();
    await expect(page.locator('.findings-not-run')).toHaveCount(0);
  });

  // A failed area has no findings, exactly like a clean one. Until 2026-12-25
  // nothing on this page named it.
  test('T-FIND-21: a failed area is named with its error', async ({ page }) => {
    await loadApp(page, '/analysis', 'measured=partial');
    await runScan(page);
    const notice = page.locator('.findings-not-run', { hasText: 'Scan failed' });
    await expect(notice).toContainText('PAM Hardening');
    await expect(notice).toContainText('Permission denied');
  });

  test('T-FIND-22: a scan where every area failed does not say "No findings"', async ({ page }) => {
    await loadApp(page, '/analysis', 'measured=none');
    await runScan(page);
    await expect(page.locator('#panel-findings .empty-state-title')).toHaveText('No results');
    // Nor does the strip count to zero: Nothing was measured.
    await expect(page.locator('.posture-strip .posture-stamp')).toBeAttached();
    await expect(page.locator('.posture-strip .posture-count')).toHaveCount(0);
  });

  // The page is built again on every visit, and the filter is not.
  test('T-FIND-23: the severity filter still shows its value after a visit elsewhere', async ({
    page,
  }) => {
    await runScan(page);
    const filter = page.getByRole('combobox', { name: 'Minimum severity' });
    await filter.selectOption('high');
    const nav = page.getByRole('navigation', { name: 'Main navigation' });
    await nav.getByRole('link', { name: 'Hardening', exact: true }).click();
    await nav.getByRole('link', { name: 'Analysis', exact: true }).click();
    await expect(filter).toHaveValue('high');
    await expect(page.locator('#panel-findings .analysis-lead')).toContainText(' of ');
  });
});

// ---------------------------------------------------------------------------
// COMPLIANCE TAB
// ---------------------------------------------------------------------------

// The frameworks are aria-pressed toggle buttons inside a named group, not
// checkboxes in a `.framework-grid`, so selecting them means reading `pressed`
// rather than `checked`.
const compliancePanel = (page) => page.getByRole('tabpanel', { name: 'Compliance' });

const frameworkToggles = (page) =>
  page.getByRole('group', { name: 'Frameworks to include' }).getByRole('button');

const setAllFrameworks = async (page, pressed) => {
  const toggles = frameworkToggles(page);
  for (let i = 0; i < (await toggles.count()); i++) {
    const toggle = toggles.nth(i);
    if ((await toggle.getAttribute('aria-pressed')) !== String(pressed)) {
      await toggle.click();
    }
  }
};
const selectAllFrameworks = (page) => setAllFrameworks(page, true);
const deselectAllFrameworks = (page) => setAllFrameworks(page, false);

const frameworkToggle = (page, name) =>
  page.getByRole('group', { name: 'Frameworks to include' }).getByRole('button', { name });

// One report's section, found by the heading that names its framework.
const reportSection = (page, name) =>
  compliancePanel(page).locator('.compliance-report', {
    has: page.getByRole('heading', { name, level: 3 }),
  });

test.describe('Compliance', () => {
  test.beforeEach(async ({ page }) => {
    await loadApp(page, '/analysis');
    await page.getByRole('tab', { name: 'Compliance' }).click();
  });

  // T-COMP-01: Tab switch shows compliance content
  test('T-COMP-01: compliance tab shows framework selection', async ({ page }) => {
    await expect(page.getByRole('group', { name: 'Frameworks to include' })).toBeVisible();
  });

  // T-COMP-13: No control applies, so there is no score to show
  //
  // The report read "0/100, Critical" until 2026-12-25, and so did the strip.
  test('T-COMP-13: a framework where nothing applied has no score', async ({ page }) => {
    await loadApp(page, '/analysis', 'measured=none');
    await runScan(page);
    await expect(page.locator('.posture-strip')).toContainText('none');
    await expect(page.locator('.posture-strip')).not.toContainText('/100');
    await page.getByRole('tab', { name: 'Compliance' }).click();
    const report = compliancePanel(page).locator('.compliance-report').first();
    await expect(report).toContainText('Not scored');
    await expect(report).not.toContainText('Critical');
  });

  // T-COMP-02: Every supported framework is offered
  //
  // This asserted six. There are ten, and there were ten before the redesign
  // touched this screen: `ComplianceFramework::ALL` gained ISO 27001, SOC 2,
  // NIST SP 800-171 and FedRAMP, and the test was never updated, so it was
  // wrong about the product rather than about the markup. The count is pinned
  // to catch a framework silently disappearing from the picker; it has to be
  // raised deliberately when `ComplianceFramework::ALL` grows.
  test('T-COMP-02: all ten frameworks are offered', async ({ page }) => {
    const toggles = frameworkToggles(page);
    await expect(toggles).toHaveCount(10);
    const names = (await toggles.allTextContents()).join(' ');
    for (const framework of [
      'CIS', 'DISA STIG', 'NIST 800-53', 'PCI-DSS', 'HIPAA', 'GDPR',
      'ISO/IEC 27001', 'SOC 2', 'NIST SP 800-171', 'FedRAMP',
    ]) {
      expect(names).toContain(framework);
    }
  });

  // T-COMP-03: CIS alone is selected while no report exists
  //
  // Nothing has been scanned here, so there is no report to open with and CIS
  // is what Generate would ask for. T-COMP-11 covers the tab with reports.
  test('T-COMP-03: CIS alone is selected before any report exists', async ({ page }) => {
    const pressed = page
      .getByRole('group', { name: 'Frameworks to include' })
      .getByRole('button', { pressed: true });
    await expect(pressed).toHaveCount(1);
    await expect(pressed).toHaveText('CIS Benchmark');
  });

  // T-COMP-04: Generate button visible and enabled
  test('T-COMP-04: Generate Reports button visible when frameworks selected', async ({ page }) => {
    const btn = page.getByRole('button', { name: /Generate Report/i });
    await expect(btn).toBeVisible();
    await expect(btn).toBeEnabled();
  });

  // T-COMP-05: Generating a report shows a report card
  //
  // `.report-card` is gone. A report renders as a level-3 heading naming its
  // framework, a control count, a score and the four control tallies, so the
  // heading is what identifies one.
  test('T-COMP-05: generating a report shows a report card', async ({ page }) => {
    const btn = page.getByRole('button', { name: /Generate Report/i });
    await btn.click();
    await expect(btn).not.toHaveText(/Generating/i, { timeout: 10000 });
    // CIS is what the tab selects without a report, so it is the one that appears.
    await expect(page.getByRole('heading', { name: 'CIS Benchmark', level: 3 })).toBeVisible();
    await expect(compliancePanel(page).getByText(/\d+ controls assessed/)).toBeVisible();
  });

  // T-COMP-06: A report carries its score and control tallies
  //
  // This asserted a `score-(high|medium|low)` class on `.compliance-score`.
  // Both are gone: the score renders as "<n>/100" beside the counts it is
  // derived from. Asserting the numbers rather than the colour is the better
  // test regardless, since a colour alone tells an operator nothing they can
  // read, and the tallies are what the score has to agree with.
  test('T-COMP-06: a report carries its score and control tallies', async ({ page }) => {
    await page.getByRole('button', { name: /Generate Report/i }).click();
    const panel = compliancePanel(page);
    await expect(panel.getByText(/^\d+\/100$/)).toBeVisible();
    for (const tally of [/\d+ Pass/, /\d+ Fail/, /\d+ Manual review/]) {
      await expect(panel.getByText(tally)).toBeVisible();
    }
  });

  // T-COMP-07: Deselect all disables generate button
  test('T-COMP-07: deselecting all frameworks disables generate button', async ({ page }) => {
    await deselectAllFrameworks(page);
    const btn = page.getByRole('button', { name: /Generate Report/i });
    await expect(btn).toBeDisabled();
  });

  // T-COMP-08: Every selected framework produces a report
  //
  // The old assertion was `toBeGreaterThanOrEqual(1)` under a name promising
  // multiple cards, so one card satisfied it: the very thing "multiple" exists
  // to exclude. An exact count is what makes this test able to fail, and it is
  // now derivable, the mock carrying a report for all ten frameworks.
  test('T-COMP-08: selecting every framework generates a report each', async ({ page }) => {
    await selectAllFrameworks(page);
    const btn = page.getByRole('button', { name: /Generate Report/i });
    await expect(btn).toBeEnabled();
    await btn.click();
    await expect(btn).not.toHaveText(/Generating/i, { timeout: 10000 });
    await expect(compliancePanel(page).getByRole('heading', { level: 3 })).toHaveCount(10);
  });

  // T-COMP-09: A status count filters the control rows of its own report
  //
  // The mock's CIS report lists three controls, one each of pass, fail and
  // manual review, so a filter that did nothing leaves three rows. The count
  // itself reads 5, not 1, and must go on reading 5: It describes the report,
  // not the rows on screen.
  test('T-COMP-09: a status count filters the controls and a second press clears it', async ({ page }) => {
    await page.getByRole('button', { name: /Generate Report/i }).click();
    const report = reportSection(page, 'CIS Benchmark');
    const rows = report.locator('.control-row');
    await expect(rows).toHaveCount(3);

    const fail = report.getByRole('button', { name: '5 Fail' });
    await expect(fail).toHaveAttribute('aria-pressed', 'false');
    await fail.click();
    await expect(fail).toHaveAttribute('aria-pressed', 'true');
    await expect(rows).toHaveCount(1);
    await expect(rows.locator('.control-status')).toHaveText('Fail');
    await expect(report.getByRole('button', { name: '33 Pass' })).toBeVisible();

    await fail.click();
    await expect(fail).toHaveAttribute('aria-pressed', 'false');
    await expect(rows).toHaveCount(3);
  });

  // T-COMP-10: A count of zero offers no filter
  test('T-COMP-10: a status count of zero is disabled', async ({ page }) => {
    await page.getByRole('button', { name: /Generate Report/i }).click();
    const report = reportSection(page, 'CIS Benchmark');
    await expect(report.getByRole('button', { name: '0 N/A' })).toBeDisabled();
    await expect(report.getByRole('button', { name: '5 Fail' })).toBeEnabled();
  });

  // T-COMP-11: Every report that exists shows, and the chips narrow them
  //
  // The scan runs after the tab was built and generates all ten reports, so
  // this also covers a picker that has to follow reports arriving late. The
  // command count is what separates filtering from regenerating: Both end with
  // the right reports.
  test('T-COMP-11: the framework chips filter the shown reports', async ({ page }) => {
    await runScan(page);
    const headings = compliancePanel(page).getByRole('heading', { level: 3 });
    await expect(headings).toHaveCount(10);
    const pressed = page
      .getByRole('group', { name: 'Frameworks to include' })
      .getByRole('button', { pressed: true });
    await expect(pressed).toHaveCount(10);

    const before = await commandCount(page, 'generate_compliance_report');
    await frameworkToggle(page, 'CIS Benchmark').click();
    await expect(headings).toHaveCount(9);
    await expect(reportSection(page, 'CIS Benchmark')).toHaveCount(0);
    await selectAllFrameworks(page);
    await expect(headings).toHaveCount(10);

    await deselectAllFrameworks(page);
    await expect(headings).toHaveCount(0);
    const emptyTitle = compliancePanel(page).locator('.empty-state-title');
    await expect(emptyTitle).toHaveText('No report for the selected frameworks');
    // Generate is disabled while nothing is selected, so the hint has to name
    // the selection step first.
    await expect(compliancePanel(page).getByRole('button', { name: 'Generate Report' })).toBeDisabled();
    await expect(compliancePanel(page).locator('.empty-state-hint'))
      .toContainText('select at least one framework and generate a report');
    expect(await commandCount(page, 'generate_compliance_report')).toBe(before);
  });

  // T-COMP-12: A filter belongs to one report and outlives a chip press
  test('T-COMP-12: a status filter stays on its own report', async ({ page }) => {
    await runScan(page);
    const cis = reportSection(page, 'CIS Benchmark');
    await cis.getByRole('button', { name: '5 Fail' }).click();
    await expect(cis.locator('.control-row')).toHaveCount(1);

    const stig = reportSection(page, /STIG/);
    await expect(stig.locator('.control-row')).toHaveCount(3);
    await frameworkToggle(page, /STIG/).click();
    await expect(stig).toHaveCount(0);
    await expect(cis.locator('.control-row')).toHaveCount(1);
  });
});

  // T-FIND-15: A config-skipped plugin is named with its remedy, apart from
  // absences the payload does not explain
  //
  // The `?skip_marker=1` fixture swaps PAM's scanned entry for the marker a
  // config-disabled plugin arrives as. The skipped notice must name PAM with
  // the config-edit remedy, and the unexplained notice - which this fixture
  // still raises for Audit and MAC, absent from every variant - must not
  // claim PAM, whose absence the marker explains. Before the skip channel,
  // both groups collapsed into one notice that named config as the
  // commonest cause of everything.
  test('T-FIND-15: a skip marker is reported as skipped by config, not unexplained', async ({ page }) => {
    await loadApp(page, '/analysis', 'skip_marker=1');
    await runScan(page);

    const skipped = page.locator('.findings-not-run', { hasText: 'skipped by configuration' });
    await expect(skipped).toContainText('PAM Hardening');
    await expect(skipped).toContainText('enabled_plugins');

    const unexplained = page.locator('.findings-not-run', { hasText: 'produced no result' });
    await expect(unexplained).toContainText('Audit Hardening');
    await expect(unexplained).not.toContainText('PAM');
  });

  // T-FIND-16: A finding says which state of the host its check read
  //
  // ssh-001 carries finding_state_source 'Saved' in gui-tests/tauri-mock.js
  // and kernel-001 carries 'Running'. The label is asserted by its text on
  // the row that owns it, because a label on the wrong row is the defect
  // that matters: it would send an operator to reload a daemon whose saved
  // config was never the problem. The row is found through a page-rooted
  // `has:`, since an inner locator built from the row itself matches nothing.
  test('T-FIND-16: a finding row names the state its check read', async ({ page }) => {
    await loadApp(page, '/analysis');
    await runScan(page);

    const sshRow = page.locator('.finding-row', {
      has: page.getByText('Root login via SSH enabled'),
    });
    await expect(sshRow.locator('.finding-source')).toHaveText('saved config');

    const kernelRow = page.locator('.finding-row', {
      has: page.getByText('ASLR not fully enabled'),
    });
    await expect(kernelRow.locator('.finding-source')).toHaveText('running state');

    await sshRow.locator('.finding-row-head').click();
    await expect(sshRow.locator('.finding-source-note')).toContainText('reloaded or restarted');
  });

  // T-FIND-17: The scan history reloads itself when a scan ends
  //
  // Two readers share `get_scan_history`: The "last scanned" stamp in `App`
  // and the Scan History tab. Each asks once on load and once after a scan, so
  // the count goes 2, then 4. The stamp alone would reach only 3, and a tab
  // that loaded twice on mount would start at 3.
  test('T-FIND-17: a finished scan refreshes the scan history', async ({ page }) => {
    await loadApp(page, '/analysis');
    const historyCalls = () => commandCount(page, 'get_scan_history');
    await expect.poll(historyCalls).toBe(2);
    await expect(page.locator('.header-subtitle')).toHaveText(/^Last scanned \S/);

    await runScan(page);
    await expect.poll(historyCalls).toBe(4);
  });

  // T-FIND-18: The privileged run says it changes nothing, and neither kind of
  // scan can start while the other runs
  //
  // A plain scan started during a privileged one used to finish second and
  // overwrite its results. `__mockLatency` holds each scan open long enough to
  // look at the other button. Both buttons keep their resting names while the
  // other scan runs, so each can be found by name. Once for each of the two
  // places the offer renders.
  for (const [label, path] of [['analysis', '/analysis'], ['dashboard', '/']]) {
    test(`T-FIND-18-${label}: verifying with sudo and scanning lock each other out`, async ({ page }) => {
      await loadApp(page, path, 'unchecked=1');
      await runScan(page);
      await page.evaluate(() => {
        window.__mockLatency = { run_scan: 2000, run_deep_scan: 2000 };
      });
      const verify = page.getByRole('button', { name: 'Verify with sudo' });
      const scan = page.getByRole('button', { name: 'Run Security Scan' });
      await expect(verify).toBeEnabled();
      await expect(page.getByText('changes nothing')).toBeVisible();

      await scan.click();
      await expect(verify).toBeDisabled();
      await expect(scan).toBeEnabled({ timeout: 10000 });

      await verify.click();
      await expect(scan).toBeDisabled();
      await expect(scan).toBeEnabled({ timeout: 10000 });
      // The privileged result left nothing unverified, so the offer is gone.
      await expect(verify).toHaveCount(0);
    });
  }

  // T-FIND-19: The scan shortcut does nothing while a privileged scan runs
  //
  // The disabled button does not guard the shortcut, which starts a scan from
  // any page. The last press shows that the shortcut itself works.
  test('T-FIND-19: Ctrl+Shift+S does not start a scan beside a privileged one', async ({ page }) => {
    await loadApp(page, '/analysis', 'unchecked=1');
    await runScan(page);
    await page.evaluate(() => {
      window.__mockLatency = { run_deep_scan: 2000 };
    });
    const scan = page.getByRole('button', { name: 'Run Security Scan' });
    await page.getByRole('button', { name: 'Verify with sudo' }).click();
    await expect(scan).toBeDisabled();

    // The pressed button is disabled now and may still hold focus, where a
    // browser can swallow the key. This moves focus off it.
    await page.getByRole('heading', { level: 1 }).click();
    await page.keyboard.press('Control+Shift+S');
    await expect(scan).toBeEnabled({ timeout: 10000 });
    expect(await commandCount(page, 'run_scan')).toBe(1);

    await page.keyboard.press('Control+Shift+S');
    await expect.poll(() => commandCount(page, 'run_scan')).toBe(2);
  });

  // T-FIND-20: A scan that found nothing does not read as no scan
  //
  // What it could not verify is said too, or a clean result claims too much.
  test('T-FIND-20: a clean scan says so and names what it could not verify', async ({ page }) => {
    await loadApp(page, '/analysis', 'unchecked=1');
    await expect(page.getByText('No findings yet')).toBeVisible();
    await page.evaluate(() => {
      const { core } = window.__TAURI__;
      const invoke = core.invoke;
      core.invoke = async (cmd, args) => {
        const reply = await invoke(cmd, args);
        if (cmd !== 'run_scan') return reply;
        return reply.map((result) => ({ ...result, scan_findings: [] }));
      };
    });
    await runScan(page);

    await expect(page.getByText('No findings', { exact: true })).toBeVisible();
    await expect(page.getByText('No findings yet')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Verify with sudo' })).toBeVisible();
  });
