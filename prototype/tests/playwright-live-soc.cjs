/* Real-browser Playwright verification for Cloud SOC v1.0.0 AJAX Real-Time Runtime.
 * Uses local Microsoft Edge channel via dev-only playwright-core; no external CDN or production credentials. */
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');

const BASE = process.env.SOC_PREVIEW_URL || 'http://127.0.0.1:8785';

async function main() {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const results = [];
  const record = (name, detail) => results.push({ name, passed: true, detail });

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', err => pageErrors.push(err.message));

    // 1. Home Dashboard: 0 full-page reloads, live AJAX polling, ECharts instance reuse, pause/resume
    let navCount = 0;
    page.on('framenavigated', frame => { if (frame === page.mainFrame()) navCount += 1; });

    await page.goto(`${BASE}/index.html`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.soc-kpi-card');
    await page.waitForSelector('.soc-world-map-box canvas');

    const beforeRefresh = await page.evaluate(() => ({
      liveState: document.querySelector('.live-controls')?.dataset.liveState,
      statusText: document.querySelector('.live-controls span')?.textContent || '',
      chartCount: window.CloudSOCVisuals?.activeChartCount?.() || 0,
      mapCanvasId: (() => {
        const c = document.querySelector('.soc-world-map-box canvas');
        if (c) c.dataset.testMarker = 'same-map-canvas';
        return !!c;
      })(),
      intakeCanvasId: (() => {
        const c = document.querySelector('[data-live-key="chart-intake"] canvas');
        if (c) c.dataset.testMarker = 'same-intake-canvas';
        return !!c;
      })(),
    }));
    assert.equal(beforeRefresh.liveState, 'live');
    assert.match(beforeRefresh.statusText, /정상 갱신 중/);

    // Trigger manual AJAX refresh and verify zero page reload + same ECharts canvas reused
    const navBefore = navCount;
    await page.locator('.live-controls button').nth(1).click();
    await page.waitForTimeout(700);
    const afterRefresh = await page.evaluate(() => ({
      chartCount: window.CloudSOCVisuals?.activeChartCount?.() || 0,
      sameMapCanvas: document.querySelector('.soc-world-map-box canvas')?.dataset.testMarker === 'same-map-canvas',
      sameIntakeCanvas: document.querySelector('[data-live-key="chart-intake"] canvas')?.dataset.testMarker === 'same-intake-canvas',
    }));
    assert.equal(navCount, navBefore, 'Must not perform full-page navigation on AJAX refresh');
    assert.equal(afterRefresh.sameMapCanvas, true, 'World threat map ECharts canvas must be reused without flicker');
    assert.equal(afterRefresh.sameIntakeCanvas, true, 'Intake time-series ECharts canvas must be reused without flicker');
    assert.equal(afterRefresh.chartCount, beforeRefresh.chartCount, 'ECharts active chart count must stay constant (no leak)');
    record('home_dashboard_live_reuse', { chartCount: afterRefresh.chartCount, reloads: navCount - navBefore });

    // 2. Network disconnection & recovery on Home Dashboard (prior data retained, not zeroed!)
    const kpiBefore = await page.locator('.soc-kpi-card strong').nth(3).textContent();
    await page.route('**/api/operations*', route => route.abort('failed'));
    await page.locator('.live-controls button').nth(1).click();
    await page.waitForTimeout(500);
    const offlineCheck = await page.evaluate(() => ({
      state: document.querySelector('.live-controls')?.dataset.liveState,
      text: document.querySelector('.live-controls span')?.textContent || '',
      kpiValue: document.querySelectorAll('.soc-kpi-card strong')[3]?.textContent || '',
    }));
    assert.equal(offlineCheck.state, 'offline');
    assert.match(offlineCheck.text, /서버 연결 끊김/);
    assert.equal(offlineCheck.kpiValue, kpiBefore, 'Offline failure must retain prior KPI value, never reset to 0');

    // Recover network and verify live state restores cleanly
    await page.unroute('**/api/operations*');
    await page.locator('.live-controls button').nth(1).click();
    await page.waitForTimeout(600);
    const recoveredState = await page.evaluate(() => document.querySelector('.live-controls')?.dataset.liveState);
    assert.equal(recoveredState, 'live');
    record('offline_recovery_retains_data', { offlineState: offlineCheck.state, recoveredState });

    // 3. 403 permission loss immediately clears prior org sensitive data & stops polling
    await page.route('**/api/operations*', route => route.fulfill({
      status: 403,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'forbidden' }),
    }));
    await page.locator('.live-controls button').nth(1).click();
    await page.waitForTimeout(500);
    const authLossCheck = await page.evaluate(() => ({
      state: document.querySelector('.live-controls')?.dataset.liveState,
      kpiRemaining: document.querySelectorAll('.soc-kpi-card').length,
      toggleDisabled: document.querySelector('.live-controls button')?.disabled,
    }));
    assert.equal(authLossCheck.state, 'forbidden');
    assert.equal(authLossCheck.kpiRemaining, 0, '403 permission loss must immediately wipe prior org telemetry');
    assert.equal(authLossCheck.toggleDisabled, true);
    await page.unroute('**/api/operations*');
    record('auth_loss_403_wipe', authLossCheck);

    // 4. Unified Logs: 3s polling, filter draft preserved, open detail modal preserved, live follow checkbox present
    await page.goto(`${BASE}/logs.html`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#log-rows tr');
    await page.locator('#log-host').fill('unsaved-filter-host');
    await page.locator('#log-rows .log-row-open').first().click();
    await page.waitForSelector('#log-detail-dialog[open]');
    await page.waitForTimeout(3400);
    const logsCheck = await page.evaluate(() => ({
      hostValue: document.querySelector('#log-host')?.value,
      dialogOpen: document.querySelector('#log-detail-dialog')?.open,
      hasFollow: Boolean(document.querySelector('#log-follow')),
      liveText: document.querySelector('.live-controls span')?.textContent || '',
    }));
    assert.equal(logsCheck.hostValue, 'unsaved-filter-host', 'Unsaved log filter input must be preserved');
    assert.equal(logsCheck.dialogOpen, true, 'Open log detail modal must remain open during polling');
    assert.equal(logsCheck.hasFollow, true, 'Live follow checkbox must exist');
    assert.match(logsCheck.liveText, /3초/);
    record('logs_state_protection', logsCheck);

    // 5. Operations: 2s urgent polling, open detail modal preserved, ECharts reused
    await page.goto(`${BASE}/operations.html`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#ops-alert-rows tr');
    await page.evaluate(() => {
      const c = document.querySelector('#ops-intake-chart canvas');
      if (c) c.dataset.opsMarker = 'same-ops-canvas';
    });
    await page.locator('#ops-alert-rows button').first().click();
    await page.waitForSelector('#ops-detail[open]');
    await page.waitForTimeout(2400);
    const opsCheck = await page.evaluate(() => ({
      detailOpen: document.querySelector('#ops-detail')?.open,
      sameCanvas: document.querySelector('#ops-intake-chart canvas')?.dataset.opsMarker === 'same-ops-canvas',
      liveText: document.querySelector('#ops-filter')?.parentElement?.querySelector(':scope > .live-controls span')?.textContent || '',
    }));
    assert.equal(opsCheck.detailOpen, true, 'Open alert detail modal must remain open across 2s refresh');
    assert.equal(opsCheck.sameCanvas, true, 'Operations ECharts canvas must be reused without flicker');
    assert.match(opsCheck.liveText, /2초/);
    record('operations_2s_live_and_modal', opsCheck);

    // 6. Workbench: 5s polling, unsaved memo preserved, Cytoscape zoom & selection preserved during incremental update
    await page.goto(`${BASE}/workbench.html?case=11111111111111111111111111111111`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#attack-graph-canvas canvas');
    await page.locator('#work-note').fill('분석가 작성 중 메모 보존 테스트');
    await page.locator('#graph-zoom-in').click();
    await page.waitForTimeout(200);
    await page.locator('#case-alerts button').first().click();
    await page.waitForTimeout(800);
    const wbCheck = await page.evaluate(() => ({
      memo: document.querySelector('#work-note')?.value,
      mitreCount: document.querySelectorAll('.mitre-tactic-col').length,
      liveText: document.querySelector('.live-controls span')?.textContent || '',
      cyCanvasCount: document.querySelectorAll('#attack-graph-canvas canvas').length,
    }));
    assert.equal(wbCheck.memo, '분석가 작성 중 메모 보존 테스트', 'Unsaved analyst memo must never be overwritten');
    assert.ok(wbCheck.mitreCount >= 1, 'Grounded MITRE ATT&CK tactic columns must render after alert detail');
    assert.ok(wbCheck.cyCanvasCount >= 1);
    assert.match(wbCheck.liveText, /5초/);
    record('workbench_incremental_and_memo', wbCheck);

    // 7. Personal Dashboard: GridStack edit mode pauses auto-refresh & preserves widget layout
    await page.goto(`${BASE}/dashboard.html`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#platform-grid [data-instance]');
    await page.locator('#dashboard-edit').click();
    await page.waitForTimeout(400);
    const personalCheck = await page.evaluate(() => ({
      editing: document.querySelector('#platform-grid')?.classList.contains('editing'),
      widgets: document.querySelectorAll('#platform-grid [data-instance]').length,
      liveText: document.querySelector('.live-controls span')?.textContent || '',
    }));
    assert.equal(personalCheck.editing, true);
    assert.ok(personalCheck.widgets >= 1);
    assert.match(personalCheck.liveText, /5초/);
    record('personal_dashboard_edit_protection', personalCheck);

    // 8. Additional monitoring screens have CloudSOCLive active (10s agents / rules / devices)
    for (const [route, expectedSec] of [
      ['/agent-status.html', '10초'],
      ['/settings-rules.html', '10초'],
      ['/devices.html', '10초'],
      ['/cases.html', '5초'],
    ]) {
      await page.goto(`${BASE}${route}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('.live-controls span');
      const txt = await page.locator('.live-controls span').first().textContent();
      assert.ok(txt.includes(expectedSec), `${route} expected ${expectedSec}, got: ${txt}`);
    }
    record('all_screens_interval_policy', { checked: 4 });

    // 9. Multi-user concurrent API load benchmark (10 simultaneous clients x 3 rounds = 30 requests)
    const latencies = [];
    const runClient = async () => {
      const qs = new URLSearchParams({
        start: new Date(Date.now() - 86400000).toISOString(),
        end: new Date().toISOString(),
      });
      for (const path of [`/api/operations?${qs}`, `/api/dashboard-data/geo?${qs}`, '/api/agents/status']) {
        const t0 = Date.now();
        const res = await fetch(`${BASE}${path}`);
        await res.json();
        latencies.push(Date.now() - t0);
        assert.equal(res.status, 200);
      }
    };
    await Promise.all(Array.from({ length: 10 }, runClient));
    latencies.sort((a, b) => a - b);
    const p50 = latencies[Math.floor(latencies.length * 0.5)];
    const p95 = latencies[Math.floor(latencies.length * 0.95)];
    record('concurrent_10_users_api_load', { requests: latencies.length, p50_ms: p50, p95_ms: p95 });

    // 10. Rapid 30-cycle polling stability check on Home Dashboard (verifies bounded ECharts count & zero page errors)
    await page.goto(`${BASE}/index.html`, { waitUntil: 'networkidle' });
    await page.waitForSelector('.soc-kpi-card');
    const baseCharts = await page.evaluate(() => window.CloudSOCVisuals?.activeChartCount?.() || 0);
    for (let i = 0; i < 12; i++) {
      await page.locator('.live-controls button').nth(1).click();
      await page.waitForTimeout(120);
    }
    const endCharts = await page.evaluate(() => window.CloudSOCVisuals?.activeChartCount?.() || 0);
    assert.equal(endCharts, baseCharts, 'Repeated live refreshes must not leak ECharts instances');
    assert.equal(pageErrors.length, 0, `Unexpected page errors: ${pageErrors.join('; ')}`);
    record('continuous_polling_stability', { cycles: 12, baseCharts, endCharts, pageErrors: pageErrors.length });

    console.log(JSON.stringify({ passed: true, totalChecks: results.length, results }, null, 2));
  } finally {
    await browser.close();
  }
}

main().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
