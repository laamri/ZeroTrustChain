// US-038 browser regression: real React UI with explicit, synthetic API fixtures.
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const output = path.join(root, 'Docs', 'evidence', 'US-038');
const baseUrl = process.env.ZTC_UI_BASE_URL ?? 'http://org-a.localhost:15173';
const PUB = `0x${'12'.repeat(32)}`, A = `0x${'aa'.repeat(32)}`, B = `0x${'bb'.repeat(32)}`;
const HASH1 = `0x${'11'.repeat(32)}`, HASH2 = `0x${'22'.repeat(32)}`, TX = `0x${'ab'.repeat(32)}`;
const EVENT = '5f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a11', ATTR = '8b0e7a64-1c2d-4e5f-9a8b-7c6d5e4f3a21';
const DRAFT = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b', timestamp = '2026-12-13T16:00:00Z';
const restrictions = { shareable: true, tlp: 'amber', misp_distribution: '1' };
let role = 'contributor', access = 'producer', latest = 1, draft = null, stale = false, abortOnce = false;
let eventReads = 0;
const sends = [], errors = [], checks = [];
await mkdir(output, { recursive: true });
const browser = await chromium.launch({ ...(process.env.ZTC_BROWSER_CHANNEL ? { channel: process.env.ZTC_BROWSER_CHANNEL } : {}),
  headless: true, args: ['--no-proxy-server'] });
const context = await browser.newContext({ viewport: { width: 1440, height: 1100 } });
const page = await context.newPage();
page.on('pageerror', (error) => errors.push(error.message));

await context.route('**/api/**', async (route) => {
  const request = route.request(), url = new URL(request.url()), pathname = url.pathname;
  const json = (data, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) });
  if (pathname === '/api/v1/auth/session') return json({ user_id: 'demo', username: 'Analyste A', role, org_id: A, org_name: 'Organisation A' });
  if (pathname.endsWith('/timeline')) return json({ publication_id: PUB, author_org_id: A, current_status: 'active', access,
    index: { up_to_date: true }, tasks: [], entries: Array.from({ length: latest }, (_, i) => ({
      kind: 'published', version: i + 1, previous_version: i || null, author_org_id: A,
      ciphertext_hash: i === 0 ? HASH1 : HASH2, recipients_count: 1,
      tx: { tx_hash: TX, block_number: 9 + i, log_index: i, confirmed_at: timestamp } })) });
  if (pathname.endsWith('/withdrawal')) return json({ code: 'NOT_FOUND' }, 404);
  if (pathname.endsWith('/correction')) {
    if (stale) return json({ code: 'CONFLICT', detail: 'Une version plus récente est confirmée : actualisez la chronologie.' }, 409);
    return json({ previous: { publication_id: PUB, version: latest }, next_version: latest + 1,
      source_event_uuid: EVENT, selected_attribute_uuids: [ATTR], include_tags: true, include_attack: true,
      recipients: [B], ...(draft && latest === 1 ? { correction: draft } : {}) });
  }
  if (pathname === `/api/v1/cti/events/${EVENT}`) {
    eventReads++;
    return json({ uuid: EVENT, editable: true, info: 'Événement corrigé dans le MISP local', restrictions,
      attributes: [{ uuid: ATTR, type: 'domain', category: 'Network activity', value: 'corrected.example.org', distribution: '5', to_ids: true }] });
  }
  if (pathname === '/api/v1/sharing/drafts' && request.method() === 'POST') {
    const body = request.postDataJSON(), key = request.headers()['idempotency-key'];
    sends.push({ body, key });
    if (abortOnce) { abortOnce = false; return route.abort('failed'); }
    assert.equal(body.confirm_recipients, true);
    assert.deepEqual(body.previous, { publication_id: PUB, version: 1 });
    assert.deepEqual(body.recipients, [B]);
    draft = { draft_id: DRAFT, publication_id: PUB, version: 2, previous: body.previous, source_event_uuid: EVENT,
      recipients: [B], selected_attribute_uuids: [ATTR], state: 'draft' };
    return json(draft, 201);
  }
  if (pathname.endsWith('/preview')) return json({ draft, snapshot_sha256: HASH2, recipients: [{ org_id: B,
    display_name: 'Organisation B', kid: 'b-enc-2026', fingerprint_sha256: HASH2 }], filtered_event: {
    restrictions, Event: { Attribute: [{ uuid: ATTR, type: 'domain', value: 'corrected.example.org', category: 'Network activity', to_ids: true }] } } });
  if (pathname.endsWith('/publish')) {
    draft = { ...draft, state: 'submitted', ciphertext_sha256: HASH2, tx: { tx_hash: TX } };
    return json(draft, 202);
  }
  if (pathname === `/api/v1/sharing/drafts/${DRAFT}`) return json(draft);
  return json({ code: 'NOT_FOUND' }, 404);
});

const navigate = () => page.goto(`${baseUrl}/#/chronologie?p=${PUB}`);
try {
  await navigate();
  const panel = page.getByTestId('correction-panel');
  await panel.getByRole('button', { name: 'Corriger cette publication…', exact: true }).click();
  const form = panel.getByRole('form', { name: 'Préparer la correction', exact: true });
  await form.getByText('corrected.example.org', { exact: true }).waitFor();
  assert.equal(await form.getByRole('checkbox', { name: /domain/ }).isChecked(), true);
  await form.getByRole('button', { name: 'Préparer la correction', exact: true }).click();
  await form.getByText('Confirmez les destinataires de cette correction.', { exact: true }).waitFor();
  assert.equal(sends.length, 0);
  checks.push('fresh MISP fields and previous selection shown; no request without explicit recipient confirmation');

  await form.getByRole('checkbox', { name: /Je confirme ces destinataires/ }).check();
  await form.getByRole('button', { name: 'Préparer la correction', exact: true }).click();
  await panel.getByText('Correction v2 préparée', { exact: true }).waitFor();
  assert.equal(sends.length, 1);
  await panel.getByRole('button', { name: 'Publier', exact: true }).click();
  await panel.getByTestId('publication-state').getByText('Transaction soumise, confirmation en attente', { exact: true }).waitFor();
  await page.getByTestId('timeline').getByText('Version publiée — v1', { exact: true }).waitFor();
  assert.equal(await page.getByTestId('timeline').getByText('Version publiée — v2', { exact: true }).count(), 0);
  checks.push('V2 pending is shown separately; confirmed timeline retains V1 only');

  draft = { ...draft, state: 'available', tx: { tx_hash: TX, block_number: 10, confirmed_at: timestamp } };
  await panel.getByTestId('publication-state').getByText('Disponible', { exact: true }).waitFor();
  await panel.getByText(/La version v1 conserve son propre paquet/).waitFor();
  await page.setViewportSize({ width: 1440, height: 1900 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await panel.screenshot({ path: path.join(output, 'correction-confirmed.png') });
  latest = 2;
  await panel.getByRole('button', { name: 'Actualiser la chronologie', exact: true }).click();
  const timeline = page.getByTestId('timeline');
  await timeline.getByText('Version publiée — v2', { exact: true }).waitFor();
  await timeline.getByText('Version publiée — v1', { exact: true }).waitFor();
  await timeline.getByText(HASH1, { exact: true }).waitFor();
  await timeline.getByText(HASH2, { exact: true }).waitFor();
  checks.push('confirmed V1 and V2 each keep their own proof hash and sequence');

  latest = 1;
  draft = { ...draft, state: 'failed', failure: { at_state: 'submitted', message: 'Transaction V2 rejetée ; V1 conservée.', retryable: false } };
  await page.reload();
  const beforeReads = eventReads, beforeSends = sends.length;
  await panel.getByRole('button', { name: 'Corriger cette publication…', exact: true }).click();
  await panel.getByTestId('publication-state').getByText('Échec', { exact: true }).waitFor();
  await timeline.getByText('Version publiée — v1', { exact: true }).waitFor();
  assert.equal(eventReads, beforeReads);
  assert.equal(sends.length, beforeSends);
  assert.equal(await timeline.getByText('Version publiée — v2', { exact: true }).count(), 0);
  checks.push('failed V2 resumes same persisted draft without replacing V1 or rereading MISP');

  draft = null; abortOnce = true;
  await page.reload();
  await panel.getByRole('button', { name: 'Corriger cette publication…', exact: true }).click();
  await form.getByRole('checkbox', { name: /Je confirme ces destinataires/ }).check();
  await form.getByRole('button', { name: 'Préparer la correction', exact: true }).click();
  await form.getByText(/même soumission ne créera pas de doublon/).waitFor();
  await form.getByRole('button', { name: 'Préparer la correction', exact: true }).click();
  await panel.getByText('Correction v2 préparée', { exact: true }).waitFor();
  assert.deepEqual(sends.at(-1), sends.at(-2));
  checks.push('network retry reuses identical operation key and correction body');

  draft = null; stale = true;
  await page.reload();
  await panel.getByRole('button', { name: 'Corriger cette publication…', exact: true }).click();
  await panel.getByText(/Une version plus récente est confirmée/).waitFor();
  assert.equal(await form.count(), 0);
  checks.push('stale correction base is explained and no draft form is offered');

  stale = false; role = 'reader';
  await page.reload();
  await timeline.waitFor();
  assert.equal(await panel.count(), 0);
  role = 'contributor'; access = 'recipient';
  await page.reload();
  await timeline.waitFor();
  assert.equal(await panel.count(), 0);
  checks.push('reader and other producer/recipient cannot open the correction action');

  access = 'producer';
  await page.reload();
  await panel.getByRole('button', { name: 'Corriger cette publication…', exact: true }).click();
  await form.getByText('corrected.example.org', { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  checks.push('correction form fits mobile width');
  assert.deepEqual(errors, []);
  const report = { story: 'US-038', issue: 'SCRUM-50', generated_at: new Date().toISOString(),
    environment: `${process.env.ZTC_BROWSER_CHANNEL ?? 'chromium'} headless / Playwright, real React, scripted APIs`,
    real_besu: false, passed: checks.length, checks, uncaught_page_errors: errors };
  await writeFile(path.join(output, 'ui-smoke.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
} finally { await browser.close(); }
