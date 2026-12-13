import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Optional browser tooling can live outside the repository; ordinary npm test stays offline.
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const baseUrl = process.env.ZTC_UI_BASE_URL ?? 'http://org-a.localhost:15173';

const PUB = `0x${'12'.repeat(32)}`, A = `0x${'aa'.repeat(32)}`, B = `0x${'bb'.repeat(32)}`, C = `0x${'cc'.repeat(32)}`;
const TX = `0x${'ab'.repeat(32)}`, timestamp = '2026-12-13T16:00:00Z';
const output = path.join(root, 'Docs', 'evidence', 'US-040');
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ ...(process.env.ZTC_BROWSER_CHANNEL ? { channel: process.env.ZTC_BROWSER_CHANNEL } : {}),
  headless: true, args: ['--no-proxy-server'] });
const context = await browser.newContext({ viewport: { width: 1440, height: 1150 } });
const page = await context.newPage();
const pageErrors = [], sends = [], checks = [];
page.on('pageerror', (error) => pageErrors.push(error.message));
let role = 'contributor', access = 'producer', recipients = [B], operation = null, abortOnce = false;
let nextState = 'submitted';
let versions = [1], slowVersionOne = false, releaseVersionOne, sawVersionOne;
await context.route('**/api/**', async (route) => {
  const request = route.request(), url = new URL(request.url()), path = url.pathname;
  const json = (data, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) });
  if (path === '/api/v1/auth/session') return json({ user_id: 'demo', username: 'Analyste A', role, org_id: A, org_name: 'Organisation A' });
  if (path.endsWith('/timeline')) return json({ publication_id: PUB, author_org_id: A, current_status: 'active', access,
    index: { up_to_date: true }, tasks: [], entries: versions.map((version) => ({ kind: 'published', version, recipients_count: 1,
      author_org_id: A, tx: { tx_hash: TX, block_number: 9 + version, log_index: version, confirmed_at: timestamp } })) });
  if (path.endsWith('/withdrawal')) return json({ code: 'NOT_FOUND' }, 404);
  if (path.endsWith('/directory')) return json({ signed_at: timestamp, items: [
    { org_id: A, display_name: 'Organisation A', own: true },
    { org_id: B, display_name: 'Organisation B', own: false },
    { org_id: C, display_name: 'Organisation C', own: false }] });
  if (path.endsWith('/recipients')) {
    const version = Number(path.match(/versions\/(\d+)\//)[1]);
    if (request.method() === 'GET') {
      if (version === 1 && slowVersionOne) {
        sawVersionOne();
        await new Promise((resolve) => { releaseVersionOne = resolve; });
      }
      return json({ publication_id: PUB, version, status: 'active', recipients: version === 2 ? [C] : recipients,
        ...(operation && version === 1 ? { operation } : {}) });
    }
    assert.equal(request.method(), 'PUT');
    const body = request.postDataJSON(), operationId = request.headers()['idempotency-key'];
    sends.push({ operation_id: operationId, recipients: body.recipients });
    if (abortOnce) { abortOnce = false; return route.abort('failed'); }
    operation = { operation_id: operationId, publication_id: PUB, version: 1, state: nextState,
      recipients: body.recipients, created_at: timestamp, updated_at: timestamp,
      tx: { tx_hash: TX, ...(nextState === 'confirmed' ? { block_number: 77, confirmed_at: timestamp } : {}) } };
    return json(operation, 202);
  }
  return json({ code: 'NOT_FOUND' }, 404);
});

try {
  await page.goto(`${baseUrl}/#/chronologie?p=${PUB}`);
  const panel = page.getByTestId('recipient-access-panel');
  await panel.getByRole('checkbox', { name: 'Organisation C', exact: true }).check();
  await panel.getByRole('button', { name: 'Confirmer les destinataires', exact: true }).click();
  await panel.getByText('Modification envoyée, en attente de confirmation', { exact: true }).waitFor();
  assert.equal(await panel.getByRole('checkbox', { name: 'Organisation C', exact: true }).isDisabled(), true);
  assert.deepEqual(recipients, [B]);
  assert.deepEqual(sends[0].recipients, [B, C]);
  checks.push('grant remains pending; controls locked; current rights remain B');

  recipients = [B, C]; operation = { ...operation, state: 'confirmed', tx: { tx_hash: TX, block_number: 77, confirmed_at: timestamp } };
  await panel.getByRole('button', { name: 'Actualiser les droits', exact: true }).click();
  await panel.getByText('Modification confirmée dans le registre', { exact: true }).waitFor();
  await panel.getByRole('checkbox', { name: 'Organisation C', exact: true }).waitFor();
  assert.equal(await panel.getByRole('checkbox', { name: 'Organisation C', exact: true }).isChecked(), true);
  await panel.getByText(/Les copies déjà reçues ne sont pas effacées/).waitFor();
  await panel.screenshot({ path: `${output}/recipients-confirmed.png` });
  checks.push('confirmation shows new current rights and copy-retention limit');

  nextState = 'reverted';
  await panel.getByRole('checkbox', { name: 'Organisation B', exact: true }).uncheck();
  await panel.getByRole('button', { name: 'Confirmer les destinataires', exact: true }).click();
  await panel.getByText('Transaction rejetée : droits précédents conservés', { exact: true }).waitFor();
  assert.deepEqual(recipients, [B, C]);
  checks.push('reverted removal never displays success or removes current B rights');

  abortOnce = true; nextState = 'submitted';
  await panel.getByRole('checkbox', { name: 'Organisation B', exact: true }).uncheck();
  await panel.getByRole('button', { name: 'Confirmer les destinataires', exact: true }).click();
  await panel.getByRole('button', { name: 'Reprendre la même demande', exact: true }).waitFor();
  await panel.getByRole('button', { name: 'Reprendre la même demande', exact: true }).click();
  await panel.getByText('Modification envoyée, en attente de confirmation', { exact: true }).waitFor();
  assert.deepEqual(sends.at(-1), sends.at(-2));
  checks.push('network interruption retains exact operation id and payload for retry');

  role = 'reader';
  await page.reload();
  await panel.getByText('Votre rôle permet de consulter les droits.', { exact: true }).waitFor();
  assert.equal(await panel.getByRole('checkbox').count(), 0);
  assert.equal(await panel.getByRole('button', { name: 'Confirmer les destinataires', exact: true }).count(), 0);
  checks.push('reader has current-rights view without modification controls');

  role = 'contributor'; access = 'recipient';
  await page.reload();
  await page.getByTestId('timeline').waitFor();
  assert.equal(await page.getByTestId('recipient-access-panel').count(), 0);
  checks.push('other producer/recipient has no recipient-management panel');

  access = 'producer'; versions = [1, 2]; operation = null;
  await page.reload();
  await panel.getByRole('checkbox', { name: 'Organisation C', exact: true }).waitFor();
  assert.equal(await panel.getByRole('combobox').inputValue(), '2');
  slowVersionOne = true;
  const observed = new Promise((resolve) => { sawVersionOne = resolve; });
  await panel.getByRole('combobox').selectOption('1');
  await observed;
  await panel.getByRole('combobox').selectOption('2');
  await panel.getByRole('checkbox', { name: 'Organisation C', exact: true }).waitFor();
  const lateResponse = page.waitForResponse((response) => response.url().includes('/versions/1/recipients'));
  releaseVersionOne();
  await lateResponse;
  await page.waitForTimeout(100);
  assert.equal(await panel.getByRole('combobox').inputValue(), '2');
  assert.equal(await panel.getByRole('checkbox', { name: 'Organisation B', exact: true }).isChecked(), false);
  checks.push('late rights response from V1 cannot replace selected V2 rights');

  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
  checks.push('recipient controls fit mobile viewport without horizontal overflow');
  assert.deepEqual(pageErrors, []);
  const report = { story: 'US-040', issue: 'SCRUM-52', generated_at: new Date().toISOString(),
    environment: `${process.env.ZTC_BROWSER_CHANNEL ?? 'chromium'} headless / Playwright, real React application, scripted API responses`,
    real_besu: false, passed: checks.length, checks, uncaught_page_errors: pageErrors };
  await writeFile(`${output}/ui-smoke.json`, JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
} finally { await browser.close(); }
