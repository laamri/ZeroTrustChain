// US-056: replay the guide against compiled React with explicitly synthetic APIs.
// No live accounts, MISP, keys, blockchain or authentication are exercised here.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import http from 'node:http';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const data = JSON.parse(await readFile('Docs/user-guide/dataset.json', 'utf8'));
const root = path.resolve('web/dist'), output = 'Docs/user-guide/images';
const server = http.createServer(async (request, response) => {
  const pathname = new URL(request.url, 'http://localhost').pathname;
  const file = path.resolve(root, '.' + (pathname === '/' ? '/index.html' : pathname));
  if (!file.startsWith(root + path.sep)) return response.writeHead(404).end();
  try {
    response.setHeader('Content-Type', file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html');
    response.end(await readFile(file));
  } catch { response.writeHead(404).end(); }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await chromium.launch({ headless: true, channel: process.env.ZTC_BROWSER_CHANNEL ?? 'msedge' });
const pub = '0x' + '12'.repeat(32), hash = '0x' + '34'.repeat(32), tx = '0x' + '56'.repeat(32);
const taskId = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b', timestamp = '2026-12-18T12:00:00Z';
const attributes = [data.domain, data.unselected_domain].map((value, index) => ({
  uuid: index ? data.unselected_attribute_uuid : data.selected_attribute_uuid,
  type: 'domain', value, category: 'Network activity', to_ids: false, distribution: '5', comment: '' }));
const event = { uuid: data.event_uuid, info: data.title, date: data.date, editable: true, published: false,
  threat_level_id: '4', analysis: '0', source: { creator_org: data.source }, tags: ['tlp:amber'],
  restrictions: data.restrictions, attribute_count: 2, attributes,
  context: { observations: [], references: [], techniques: [], confidence: null } };
const publication = { publication_id: pub, version: 1, author_org_id: data.org_a, status: 'active',
  ciphertext_hash: hash, tx: { tx_hash: tx, block_number: 9, confirmed_at: timestamp } };
let role = 'coordinator', org = data.org_a, draft, reception = null, reject = false, unavailable = false;
let prepared = 0, imported = 0;
const checks = [], errors = [], unknown = [];
const check = scenario => checks.push({ scenario, passed: true });
try {
  await mkdir(output, { recursive: true });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 }, locale: 'fr-FR', timezoneId: 'UTC' });
  page.setDefaultTimeout(12000);
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url()), p = url.pathname, method = request.method();
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (p.endsWith('/auth/session')) return json({ user_id: 'synthetic-self', username: 'atelier', role, org_id: org });
    if (p === '/api/v1/admin/membership-requests') return json({ items: [{ request_id: taskId,
      display_name: 'Organisation synthétique B', legal_name: 'Laboratoire fictif B', submitted_at: timestamp }] });
    if (p === '/api/v1/auth/users') return json({ items: [
      { user_id: 'synthetic-self', username: 'admin-atelier-a', role: 'org_admin', status: 'active' },
      { user_id: 'synthetic-analyst', username: 'analyste-atelier-a', role: 'contributor', status: 'active' },
      { user_id: 'synthetic-reader', username: 'lecteur-atelier-a', role: 'reader', status: 'active' }] });
    if (p === '/api/v1/cti/attack-techniques') return json({ dataset: 'ATT&CK', version: 'atelier', techniques: [] });
    if (p === '/api/v1/cti/events') return json({ items: [{ ...event, ...data.restrictions, source: data.source }], next_cursor: null });
    if (p === `/api/v1/cti/events/${data.event_uuid}`) return json(event);
    if (p === '/api/v1/sharing/drafts' && method === 'POST') {
      const body = request.postDataJSON();
      assert.equal(body.source_event_uuid, data.event_uuid);
      assert.deepEqual(body.selected_attribute_uuids, [data.selected_attribute_uuid]);
      assert.deepEqual(body.recipients, [data.org_b]);
      prepared++;
      draft = { draft_id: taskId, publication_id: pub, version: 1, state: 'draft', source_event_uuid: data.event_uuid };
      return json(draft, 201);
    }
    if (p === `/api/v1/sharing/drafts/${taskId}/preview`) return json({ draft, snapshot_sha256: hash,
      recipients: [{ org_id: data.org_b, display_name: 'Organisation synthétique B', kid: 'atelier-b', fingerprint_sha256: hash }],
      filtered_event: { restrictions: data.restrictions, Event: { Attribute: [attributes[0]], Tag: [{ name: 'tlp:amber' }] } } });
    if (p === `/api/v1/sharing/drafts/${taskId}/publish`) {
      draft = { ...draft, state: 'available', ciphertext_sha256: hash, tx: publication.tx };
      return json(draft, 202);
    }
    if (p === '/api/v1/sharing/catalog') return json({ items: [{ publication }] });
    if (p.includes('/catalog/')) return json({ publication, producer: { display_name: data.source, available: true } });
    if (p.endsWith('/withdrawal')) return json({ code: 'NOT_FOUND' }, 404);
    if (p === '/api/v1/sharing/directory') return json({ signed_at: timestamp, items: [
      { org_id: data.org_a, display_name: data.source, own: true },
      { org_id: data.org_b, display_name: 'Organisation synthétique B', own: false }] });
    if (p.endsWith('/recipients')) return json({ publication_id: pub, version: 1, status: 'active', recipients: [data.org_b] });
    if (p.endsWith('/timeline')) return json({ publication_id: pub, author_org_id: data.org_a,
      current_status: 'active', access: org === data.org_a ? 'producer' : 'recipient',
      entries: [{ kind: 'published', state: 'confirmed', version: 1, author_org_id: data.org_a,
        ciphertext_hash: hash, recipients_count: 1, includes_you: org === data.org_b,
        tx: { ...publication.tx, log_index: 0 } }], tasks: [], index: { up_to_date: true } });
    if (p.includes('/versions/') && p.endsWith('/assessments')) return json({ publication_id: pub, version: 1, source: 'registry', items: [] });
    if (p === '/api/v1/sharing/assessments') return json({ code: 'NOT_FOUND' }, 404);
    if (p === '/api/v1/sharing/receptions') {
      if (method === 'GET') return json({ items: reception ? [reception] : [] });
      assert.deepEqual(request.postDataJSON(), { publication_id: pub, version: 1 });
      reception = reject ? { import_id: taskId, state: 'rejected', rejection: { code: 'HASH_MISMATCH' } }
        : { import_id: taskId, state: 'verified', verification: { match: true } };
      return json(reception, 202);
    }
    if (p === `/api/v1/sharing/receptions/${taskId}/preview`) return json({
      integrity: { computed_sha256: hash, note: 'Intégrité vérifiée, véracité non prouvée.' },
      provenance: { producer_org_id: data.org_a, producer_name: data.source, version: 1, tx_hash: tx },
      restrictions: data.restrictions, announced: { threat_level_id: 4, analysis: 0, attack_techniques: [] },
      content: { info: data.title, attributes: [attributes[0]] } });
    if (p === `/api/v1/sharing/receptions/${taskId}/comparison`) return json({ requires_acceptance: false, previous: null });
    if (p === `/api/v1/sharing/receptions/${taskId}/import`) {
      if (unavailable) return json({ code: 'MISP_UNREACHABLE' }, 503);
      imported++; reception = { ...reception, state: 'imported', misp_event_uuid: '4f1c7c2e-9d3a-4b8e-a1f0-2c6d8e4b7a12' };
      return json(reception);
    }
    unknown.push(`${method} ${p}`);
    return json({ code: 'NOT_FOUND' }, 404);
  });
  const navigate = async (hashPath, nextRole = role, nextOrg = org) => {
    role = nextRole; org = nextOrg;
    await page.goto('about:blank');
    const host = role === 'coordinator' ? 'd' : org === data.org_b ? 'b' : 'a';
    await page.goto(`http://org-${host}.localhost:${server.address().port}/#/${hashPath}`);
  };
  await navigate('consortium');
  await page.getByTestId('membership-queue').getByText(/Organisation synthétique B/).waitFor();
  await page.locator('section.panel').filter({ has: page.getByTestId('membership-queue') }).screenshot({ path: `${output}/adhesions.png` });
  check('coordinator-admission-queue-with-synthetic-company');
  await navigate('equipe', 'org_admin');
  await page.getByTestId('collaborators-list').getByText('analyste-atelier-a', { exact: true }).waitFor();
  await page.getByTestId('collaborators').screenshot({ path: `${output}/collaborateurs.png` });
  check('org-admin-distinct-collaborator-roles-without-invitation-secret');
  await navigate('renseignements', 'contributor');
  await page.getByTestId('events-list').getByRole('button', { name: 'Ouvrir', exact: true }).click();
  const form = page.getByTestId('draft-form');
  await form.getByRole('button', { name: 'Préparer le brouillon' }).click();
  await form.getByText('Corrigez les champs signalés.', { exact: true }).waitFor();
  assert.equal(prepared, 0); check('incomplete-selection-does-not-submit-draft');
  // Capture the ready form in a fresh view, without stale validation messages.
  await page.reload();
  await page.getByTestId('events-list').getByRole('button', { name: 'Ouvrir', exact: true }).click();
  await form.getByRole('checkbox', { name: `domain ${data.domain}`, exact: true }).check();
  await form.getByLabel('Destinataires (identifiants d’organisation 0x…, un par ligne)').fill(data.org_b);
  await form.screenshot({ path: `${output}/preparation.png` });
  await form.getByRole('button', { name: 'Préparer le brouillon' }).click();
  const preview = page.getByTestId('draft-preview');
  await preview.getByText('Brouillon préparé', { exact: true }).waitFor();
  assert.equal(prepared, 1);
  assert.equal(await preview.getByText(data.unselected_domain, { exact: true }).count(), 0);
  check('A-prepares-only-selected-attribute-for-B');
  await preview.getByRole('button', { name: 'Publier', exact: true }).click();
  await preview.getByTestId('publication-state').getByText('Disponible', { exact: true }).waitFor();
  await preview.screenshot({ path: `${output}/publication.png` });
  check('A-publishes-and-sees-available-proof');
  await navigate(`chronologie?p=${pub}`);
  await page.getByTestId('timeline').getByText('Version publiée — v1', { exact: true }).waitFor();
  await page.getByTestId('timeline').screenshot({ path: `${output}/chronologie.png` });
  check('confirmed-version-is-found-in-timeline');
  const openCatalog = async (nextRole = 'contributor') => {
    await navigate('catalogue', nextRole, data.org_b);
    await page.getByRole('button', { name: 'Ouvrir la fiche', exact: true }).click();
  };
  await openCatalog();
  let panel = page.getByTestId('reception');
  await panel.getByRole('button', { name: 'Récupérer et vérifier', exact: true }).click();
  await panel.getByRole('heading', { name: 'Intégrité', exact: true }).waitFor();
  await panel.getByText(data.domain, { exact: false }).waitFor();
  assert.equal(await panel.getByText(data.unselected_domain, { exact: true }).count(), 0);
  check('B-verifies-and-previews-only-selected-content');
  unavailable = true;
  await panel.getByRole('button', { name: 'Importer dans mon MISP', exact: true }).click();
  await panel.getByText('MISP local indisponible : rien n’a été importé, réessayez.', { exact: true }).waitFor();
  assert.equal(imported, 0); check('MISP-outage-is-explained-without-success');
  unavailable = false;
  await panel.getByRole('button', { name: 'Importer dans mon MISP', exact: true }).click();
  await panel.getByText('Importée', { exact: true }).waitFor();
  assert.equal(imported, 1);
  await panel.screenshot({ path: `${output}/import.png` });
  check('B-explicitly-imports-after-verification');
  await openCatalog('reader');
  await page.getByTestId('catalog-entry').getByRole('heading', { name: 'Fiche de publication' }).waitFor();
  assert.equal(await page.getByTestId('reception').count(), 0);
  check('reader-can-read-metadata-without-recovery-or-import-action');
  reception = null; reject = true;
  await openCatalog();
  panel = page.getByTestId('reception');
  await panel.getByRole('button', { name: 'Récupérer et vérifier', exact: true }).click();
  await panel.getByText(/Empreinte différente de la preuve du registre/).waitFor();
  assert.equal(await panel.getByRole('button', { name: 'Importer dans mon MISP', exact: true }).count(), 0);
  assert.equal(await panel.getByRole('heading', { name: /^Contenu/ }).count(), 0);
  await panel.screenshot({ path: `${output}/refus.png` });
  check('altered-package-displays-no-content-or-import-action');
  assert.deepEqual(errors, []); assert.deepEqual(unknown, []);
  check('no-browser-errors-or-unmodelled-API-requests');
  await mkdir('reports', { recursive: true });
  await writeFile('reports/us056-ui.json', JSON.stringify({ story: 'US-056',
    revision: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    topology: `Compiled React / synthetic API fixtures / ${process.env.ZTC_BROWSER_CHANNEL ?? 'msedge'} headless`,
    real_backend: false, real_authentication: false, human_peer_review: 'pending', passed: true, checks }, null, 2) + '\n');
  console.log(`US-056 guide: ${checks.length} checks passed`);
} finally { await browser.close(); await new Promise(resolve => server.close(resolve)); }
