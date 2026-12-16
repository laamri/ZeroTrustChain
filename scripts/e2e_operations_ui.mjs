// US-046: real React UI, synthetic diagnostics, no live account, MISP or chain mutation.
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const output = path.resolve('Docs/evidence/US-046');
await mkdir(output, { recursive: true });
const TRACE = '12345678-1234-4234-8234-123456789abc';
let role = 'org_admin', failing = false;
const requests = [], checks = [], errors = [];
const browser = await chromium.launch({ channel: process.env.ZTC_BROWSER_CHANNEL ?? 'msedge', headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } });
page.on('pageerror', (error) => errors.push(error.message));
await page.route('**/api/**', async (route) => {
  const url = new URL(route.request().url());
  const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  if (url.pathname.endsWith('/auth/session')) return json({ user_id: TRACE, username: 'Opérateur synthétique', role,
    org_id: `0x${'a1'.repeat(32)}`, org_name: 'Organisation A' });
  if (url.pathname.includes('/operations/')) {
    requests.push(url.pathname);
    if (failing) return json({ code: 'INTERNAL' }, 503);
    const id = url.pathname.includes('/cti/') ? 'cti' : url.pathname.includes('/sharing/') ? 'sharing' : 'blockchain';
    const summary = { metrics: { requests: 42, errors: 2, inflight: 1, mean_ms: 12, max_ms: 88, uptime_seconds: 3600 },
      diagnostics_degraded: false, retention_days: 14, max_events: 10000, metrics_scope: 'since_process_start',
      events: [{ at: 1797422400, trace_id: TRACE, event: 'transaction_observed', kind: 'transaction',
        reference: `0x${'ab'.repeat(32)}`, state: 'confirmed' }] };
    if (url.pathname.includes('/traces/')) return json(summary);
    return json({ service: id, organization: 'org-a', process: 'up', status: id === 'sharing' ? 'up' : 'degraded',
      dependencies: id === 'cti' ? { misp: 'down' } : id === 'sharing' ? { registry: 'up', cti_process: 'up' } : { besu: 'up' },
      tasks: id === 'cti' ? { misp_writes: { pending: 1, created: 12 } } : id === 'sharing'
        ? { publications: { submitted: 2, failed: 1 }, receptions: { verified: 1 } }
        : { transactions: { submitted: 2, confirmed: 8 } },
      index: id === 'blockchain' ? { head: 45, checkpoint: 40, lag_blocks: 3, pending_notifications: 2, degraded: true } : null,
      ...summary });
  }
  return json({ code: 'NOT_FOUND' }, 404);
});
try {
  await page.goto((process.env.ZTC_WEB_UI_URL ?? 'http://org-a.localhost:5187') + '/#/exploitation');
  const panel = page.getByTestId('operations-panel');
  await panel.getByText('Indisponible', { exact: true }).waitFor();
  await panel.getByText('3 blocs', { exact: true }).waitFor();
  assert.equal(await page.locator('[data-route="operations"]').count(), 1);
  checks.push('administrator sees unavailable MISP, task counts and measured index lag');
  await panel.getByLabel('Identifiant de trace').fill(TRACE);
  await Promise.all([page.waitForResponse((response) => response.url().includes('/operations/traces/')),
    panel.getByRole('button', { name: 'Rechercher la trace', exact: true }).click()]);
  checks.push('trace search reads the three local service endpoints');
  await page.screenshot({ path: path.join(output, 'operations-desktop.png'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await page.locator('.sidebar').evaluate(async (element) => {
    await Promise.all(element.getAnimations().map((animation) => animation.finished.catch(() => {})));
  });
  await page.screenshot({ path: path.join(output, 'operations-mobile.png'), fullPage: true });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 2));
  checks.push('mobile diagnostic layout has no horizontal overflow');
  failing = true;
  await panel.getByRole('button', { name: 'Actualiser les diagnostics', exact: true }).click();
  await panel.getByRole('alert').first().waitFor();
  assert.equal(await panel.locator('.badge.up').count(), 0);
  checks.push('an unavailable service replaces its previous healthy state');
  role = 'reader'; requests.length = 0;
  await page.reload();
  await page.getByText(/Votre rôle ne permet pas/).first().waitFor();
  assert.equal(await page.locator('[data-route="operations"]').count(), 0);
  assert.deepEqual(requests, []);
  checks.push('reader has neither navigation entry nor diagnostic request');
  assert.deepEqual(errors, []);
  const report = { story: 'US-046', issue: 'SCRUM-53', generated_at: new Date().toISOString(),
    environment: 'Playwright Edge, real React, synthetic API', real_besu: false, real_misp: false,
    passed: checks.length, checks, uncaught_page_errors: errors };
  await writeFile(path.join(output, 'ui-smoke.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
} finally { await browser.close(); }
