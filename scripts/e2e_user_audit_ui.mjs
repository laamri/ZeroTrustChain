// Real React UI with synthetic API data: no live account, MISP or chain mutation.
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const output = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../Docs/evidence/US-059');
await mkdir(output, { recursive: true });
const ID = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
const PUB = `0x${'59'.repeat(32)}`, TX = `0x${'ab'.repeat(32)}`;
let role = 'org_admin', status = 200;
const requests = [], errors = [], checks = [];
const browser = await chromium.launch({ ...(process.env.ZTC_BROWSER_CHANNEL ? { channel: process.env.ZTC_BROWSER_CHANNEL } : {}), headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 1200 } });
page.on('pageerror', (err) => errors.push(err.message));
await page.route('**/api/**', async (route) => {
  const url = new URL(route.request().url());
  const json = (body, code = 200) => route.fulfill({ status: code, contentType: 'application/json', body: JSON.stringify(body) });
  if (url.pathname.endsWith('/auth/session')) return json({ user_id: ID, username: 'Admin synthétique', role, org_id: PUB, org_name: 'Organisation A' });
  if (url.pathname.endsWith('/auth/audit')) {
    requests.push(Object.fromEntries(url.searchParams));
    if (status !== 200) return json({ code: 'ROLE_FORBIDDEN' }, status);
    const older = url.searchParams.has('before');
    return json({ retention_days: 90, max_events: 100000, next_before: older ? null : 42, items: [{
      event_id: older ? 41 : 43, at: 1797253200, org_id: PUB, user_id: ID, role: 'contributor',
      action: older ? 'withdrawPublication' : 'publishDraft', correlation_id: ID,
      outcome: older ? 'denied' : 'accepted', http_status: older ? 403 : 202,
      metadata: { publication_id: PUB, version: 2, tx_hash: TX, service_state: 'submitted',
        ...(older ? { error_code: 'ROLE_FORBIDDEN' } : {}) },
    }] });
  }
  return json({ code: 'NOT_FOUND' }, 404);
});
const base = process.env.ZTC_UI_BASE_URL ?? 'http://org-a.localhost:15173';
try {
  await page.goto(`${base}/#/audit`);
  const panel = page.getByTestId('user-audit');
  await panel.locator('.badge').filter({ hasText: 'Acceptée, en cours' }).waitFor();
  await panel.getByText(/Une acceptation ne vaut pas confirmation blockchain/).waitFor();
  await panel.getByText(/ne constitue pas une preuve d’immutabilité/).waitFor();
  assert.equal(await page.locator('[data-route="audit"]').count(), 1);
  checks.push('administrator sees attribution, references and honest pending/immutability labels');
  await panel.getByLabel('Action', { exact: true }).selectOption('publishDraft');
  await Promise.all([page.waitForResponse((res) => res.url().includes('action=publishDraft')),
    panel.getByRole('button', { name: 'Filtrer', exact: true }).click()]);
  await panel.getByRole('button', { name: 'Plus anciennes' }).click();
  await panel.locator('.badge').filter({ hasText: 'Refusée' }).waitFor();
  assert.equal(requests.at(-1).before, '42');
  assert.equal(requests.at(-1).action, 'publishDraft');
  assert.equal('org_id' in requests.at(-1), false);
  checks.push('filters and stable pagination carry no tenant selector');
  await panel.getByRole('button', { name: 'Les plus récentes' }).click();
  await panel.locator('.badge').filter({ hasText: 'Acceptée, en cours' }).waitFor();
  await page.screenshot({ path: path.join(output, 'audit-admin.png'), fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  checks.push('audit page fits a 390px mobile viewport');
  status = 403;
  await panel.getByRole('button', { name: 'Actualiser' }).click();
  await panel.getByRole('alert').waitFor();
  assert.equal(await panel.locator('.audit-entries').count(), 0);
  checks.push('server refusal removes previous audit data');
  role = 'reader'; status = 200;
  const count = requests.length;
  await page.reload();
  await page.getByRole('heading', { name: 'Accès non autorisé' }).waitFor();
  assert.equal(await page.locator('[data-route="audit"]').count(), 0);
  assert.equal(requests.length, count);
  checks.push('reader has neither navigation entry nor API request when opening audit URL');
  assert.deepEqual(errors, []);
  const report = { story: 'US-059', issue: 'SCRUM-56', generated_at: new Date().toISOString(),
    environment: 'Playwright Edge, real React, synthetic API', real_besu: false, real_misp: false,
    passed: checks.length, checks, uncaught_page_errors: errors };
  await writeFile(path.join(output, 'ui-smoke.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
} finally { await browser.close(); }
