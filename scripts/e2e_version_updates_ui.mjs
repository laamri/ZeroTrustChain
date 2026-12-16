// Real React UI, synthetic API responses. No real account, MISP event or chain is modified.
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const output = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../Docs/evidence/US-042');
await mkdir(output, { recursive: true });
const ID = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b', PREV = '9a1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
const PUB = `0x${'42'.repeat(32)}`, A = `0x${'aa'.repeat(32)}`, B = `0x${'bb'.repeat(32)}`, TX = `0x${'ab'.repeat(32)}`;
const browser = await chromium.launch({ ...(process.env.ZTC_BROWSER_CHANNEL ? { channel: process.env.ZTC_BROWSER_CHANNEL } : {}), headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 1500 } });
const checks = [], errors = [], writes = [];
page.on('pageerror', (error) => errors.push(error.message));
let role = 'contributor', comparisonStatus = 200, importStatus = 200;
let task = { import_id: ID, state: 'verified', version: 2, publication_id: PUB, producer_org_id: B, verification: { match: true } };
const proof = { publication_id: PUB, version: 2, previous_version: 1, author_org_id: B, status: 'active', ciphertext_hash: TX,
  tx: { tx_hash: TX, block_number: 22, confirmed_at: '2026-12-14T12:00:00Z' } };
await page.route('**/api/**', async (route) => {
  const req = route.request(), url = new URL(req.url());
  const json = (data, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) });
  if (url.pathname === '/api/v1/auth/session') return json({ user_id: 'reader-b', username: 'Analyste destinataire', role, org_id: A, org_name: 'Organisation destinataire' });
  if (url.pathname === '/api/v1/sharing/catalog') return json({ items: [{ publication: proof }], next_cursor: null });
  if (url.pathname.includes('/catalog/')) return json({ publication: proof, producer: { org_id: B, display_name: 'Producteur B', available: true } });
  if (url.pathname.endsWith('/receptions') && req.method() === 'GET') return json({ items: [] });
  if (url.pathname.endsWith('/receptions')) return json(task, 202);
  if (url.pathname.endsWith('/preview')) return json({ provenance: { producer_name: 'Producteur B', version: 2, tx_hash: TX },
    integrity: { computed_sha256: TX, note: 'Intégrité vérifiée.' }, restrictions: { tlp: 'amber' },
    announced: { attack_techniques: [] }, content: { info: 'Correction publiée', attributes: [{ type: 'domain', value: 'corrected.example.org' }] } });
  if (url.pathname.endsWith('/comparison')) return comparisonStatus !== 200 ? json({ code: 'NOT_FOUND' }, comparisonStatus) : json({
    import_id: ID, version: 2, previous: { import_id: PREV, version: 1, misp_event_uuid: PREV },
    requires_acceptance: task.state !== 'imported', local_analysis_preserved: true, scope: 'producer_snapshots', changes: {
      fields: [{ field: 'info', before: 'Ancien titre', after: 'Correction publiée' }],
      attributes: { added: [{ uuid: 'new', type: 'ip-dst', value: '198.51.100.10', to_ids: true }], removed: [], changed: [{ uuid: 'old',
        before: { type: 'domain', value: 'old.example.org', to_ids: true }, after: { type: 'domain', value: 'corrected.example.org', to_ids: false } }] } } });
  if (url.pathname.endsWith('/import')) {
    writes.push({ body: req.postDataJSON(), key: req.headers()['idempotency-key'] });
    if (importStatus !== 200) return json({ code: 'MISP_UNREACHABLE' }, importStatus);
    task = { ...task, state: 'imported', misp_event_uuid: ID, previous_import_id: PREV };
    return json(task);
  }
  return json({ code: 'NOT_FOUND' }, 404);
});
async function open() {
  await page.goto(`${process.env.ZTC_UI_BASE_URL ?? 'http://org-a.localhost:15173'}/#/catalogue`);
  await page.getByRole('button', { name: 'Ouvrir la fiche', exact: true }).click();
}
try {
  await open();
  const panel = page.getByTestId('reception');
  await panel.getByRole('button', { name: 'Récupérer et comparer v2', exact: true }).click();
  await panel.getByTestId('version-comparison').waitFor();
  await panel.getByText(/old.example.org.*corrected.example.org/).waitFor();
  const submit = panel.getByRole('button', { name: 'Accepter et importer v2', exact: true });
  assert.equal(await submit.isDisabled(), true);
  await panel.getByText(/Vos annotations locales ne sont pas fusionnées ni effacées/).waitFor();
  assert.equal(writes.length, 0);
  checks.push('accessible V2 exposes verified changes, annotation-preservation message and disabled acceptance');
  await panel.getByRole('checkbox', { name: /J’accepte cette correction/ }).check();
  importStatus = 503;
  await submit.click();
  await panel.getByText(/MISP local indisponible/).waitFor();
  assert.equal(await panel.getByText(/Importé dans le MISP local/).count(), 0);
  importStatus = 200;
  await submit.click();
  await panel.getByText(/Importé dans le MISP local/).waitFor();
  assert.deepEqual(writes[0], writes[1]);
  assert.deepEqual(writes[1].body, { accept_update: true, previous_import_id: PREV });
  await page.evaluate(() => scrollTo(0, 0));
  await panel.screenshot({ path: path.join(output, 'update-imported.png') });
  checks.push('explicit agreement binds V1; failed import has no success state and retry preserves operation and body');
  task = { ...task, state: 'verified' }; comparisonStatus = 404;
  await page.reload();
  await page.getByRole('button', { name: 'Ouvrir la fiche', exact: true }).click();
  await panel.getByRole('button', { name: 'Récupérer et comparer v2', exact: true }).click();
  await panel.getByText(/Aucune preuve confirmée/).waitFor();
  assert.equal(await submit.count(), 0);
  checks.push('revoked comparison offers no import action');
  role = 'reader'; comparisonStatus = 200;
  await page.reload();
  await page.getByRole('button', { name: 'Ouvrir la fiche', exact: true }).click();
  assert.equal(await page.getByTestId('reception').count(), 0);
  checks.push('reader can browse metadata but cannot start update import');
  assert.deepEqual(errors, []);
  const report = { story: 'US-042', issue: 'SCRUM-58', generated_at: new Date().toISOString(),
    environment: 'Playwright, real React, scripted APIs', real_besu: false, real_misp: false, passed: checks.length, checks, uncaught_page_errors: errors };
  await writeFile(path.join(output, 'ui-smoke.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
} finally { await browser.close(); }
