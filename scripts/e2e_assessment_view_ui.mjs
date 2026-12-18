// US-045: compiled React, synthetic opinions and privacy failure cases.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import http from 'node:http';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const root = path.resolve('web/dist');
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
const pub = '0x' + '12'.repeat(32), a = '0x' + 'aa'.repeat(32), b = '0x' + 'bb'.repeat(32), c = '0x' + 'cc'.repeat(32);
const hash = '0x' + '34'.repeat(32), tx = '0x' + '56'.repeat(32), operation = '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b';
const privateText = 'Observation synthétique à examiner. <script>window.partnerInjected=true</script>';
const opinion = (org, version, verdict) => ({ publication_id: pub, version, assessor_org_id: org,
  justification_sha256: hash, verdict, confidence: 35, created_at: '2026-12-18T12:00:00Z' });
const items = version => [{ assessment: opinion(a, version, version === 1 ? 'doubtful' : 'plausible'),
  display_name: 'Partenaire synthétique A', justification_access: 'eligible' }, ...(version === 1 ? [{
    assessment: opinion(c, 1, 'corroborated'), display_name: 'Partenaire synthétique C', justification_access: 'restricted' }] : [])];
const publication = { publication_id: pub, version: 1, author_org_id: b, status: 'active', ciphertext_hash: hash,
  tx: { tx_hash: tx, block_number: 9, confirmed_at: '2026-12-18T12:00:00Z' } };
let localConfirmed = false, mode = 'ok', release;
const checks = [], errors = [];
const check = scenario => checks.push({ scenario, passed: true });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } });
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url()), p = url.pathname;
    const json = (data, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(data) });
    if (p.endsWith('/auth/session')) return json({ user_id: 'synthetic', role: 'contributor', org_id: a });
    if (p === '/api/v1/sharing/catalog') return json({ items: [{ publication }] });
    if (p.includes('/catalog/')) return json({ publication, producer: { display_name: 'Producteur synthétique B', available: true } });
    if (p.endsWith('/timeline')) return json({ publication_id: pub, access: 'recipient', current_status: 'active', author_org_id: b,
      entries: [1, 2].map(version => ({ kind: 'published', state: 'confirmed', version, author_org_id: b,
        recipients_count: 2, includes_you: true, ciphertext_hash: hash, tx: { tx_hash: tx, log_index: version, block_number: 9 } })),
      tasks: [], index: { degraded: false, checkpoint: 9, head: 16, lag_blocks: 7, up_to_date: false } });
    if (p === '/api/v1/sharing/assessments') {
      if (url.searchParams.get('version') === '2') return json({ code: 'NOT_FOUND' }, 404);
      return json({ ...opinion(a, 1, 'doubtful'), operation_id: operation, state: localConfirmed ? 'confirmed' : 'submitted',
        tx: localConfirmed ? { tx_hash: tx, block_number: 12, confirmed_at: '2026-12-18T12:00:00Z' } : { tx_hash: tx } });
    }
    if (p === '/api/v1/sharing/receptions') return json({ items: [{ import_id: operation, state: 'verified', verification: { match: true } }] });
    if (p.includes('/receptions/') && p.endsWith('/preview')) return json({ integrity: { computed_sha256: hash, note: 'Intégrité vérifiée, véracité non prouvée.' },
      provenance: { producer_org_id: b, version: 1, tx_hash: tx }, restrictions: { tlp: 'amber', misp_distribution: '0' },
      announced: { threat_level_id: 4, analysis: 0, attack_techniques: [] }, content: { info: 'Événement synthétique', attributes: [] } });
    if (p.includes('/receptions/') && p.endsWith('/comparison')) return json({ requires_acceptance: false, previous: null });
    if (p.includes('/receptions/')) return json({ import_id: operation, state: 'verified', verification: { match: true } });
    if (p.includes('/versions/') && p.endsWith('/assessments')) {
      const version = Number(p.match(/\/versions\/(\d+)/)[1]);
      return json({ publication_id: pub, version, source: 'registry', items: items(version) });
    }
    if (p.includes('/versions/') && p.endsWith('/justification')) {
      const version = Number(p.match(/\/versions\/(\d+)/)[1]);
      if (mode === 'forbidden') return json({ code: 'NOT_FOUND' }, 404);
      const data = { assessment: items(version)[0].assessment, justification: privateText,
        integrity: { match: true, expected_sha256: hash, computed_sha256: mode === 'tampered' ? tx : hash } };
      if (mode === 'defer') { await new Promise(resolve => { release = resolve; }); }
      return json(data);
    }
    return json({ code: 'NOT_FOUND' }, 404);
  });
  await page.goto(`http://org-a.localhost:${server.address().port}/#/catalogue`);
  await page.getByRole('button', { name: 'Ouvrir la fiche' }).click();
  let panel = page.getByTestId('partner-assessments');
  await panel.getByText('Des avis différents sont exprimés.', { exact: false }).waitFor();
  assert.equal(await panel.getByTestId('partner-opinion').count(), 2); check('contradictory-opinions-retain-both-authors-and-version');
  await panel.getByTestId('assessment-local-task').getByText('Transaction en attente', { exact: true }).waitFor();
  check('local-pending-task-is-separated-from-registry-opinions');
  await panel.getByTestId('assessment-index-notice').waitFor();
  assert.match(await panel.getByTestId('assessment-index-notice').textContent(), /Index en retard de 7 blocs/);
  check('lagging-index-is-explicit-while-registry-opinions-remain-visible');
  assert.equal(await panel.getByText('Menace certaine', { exact: true }).count(), 0); check('no-automatic-truth-label');
  const other = panel.getByTestId('partner-opinion').filter({ hasText: 'Partenaire synthétique C' });
  assert.equal(await other.getByRole('button').count(), 0); check('restricted-audience-has-no-open-action');
  await page.getByRole('button', { name: 'Reprendre la réception', exact: true }).click();
  await page.getByRole('heading', { name: 'Confiance annoncée par le producteur', exact: true }).waitFor();
  await page.getByRole('heading', { name: 'Intégrité', exact: true }).waitFor(); check('producer-confidence-integrity-and-partner-opinions-are-distinct');
  localConfirmed = true;
  await panel.getByRole('button', { name: 'Actualiser les avis' }).click();
  await panel.getByRole('button', { name: 'Ouvrir la justification vérifiée' }).click();
  await panel.getByTestId('partner-justification').getByText(privateText, { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.partnerInjected), undefined); check('verified-detail-renders-as-text');
  await mkdir('Docs/evidence/US-045', { recursive: true });
  await panel.screenshot({ path: 'Docs/evidence/US-045/partner-opinions.png' });
  mode = 'tampered';
  await panel.getByRole('button', { name: 'Ouvrir la justification vérifiée' }).click();
  await panel.getByText('Justification non concordante : aucun contenu affiché.').waitFor();
  assert.equal(await panel.getByTestId('partner-justification').count(), 0); check('mismatched-hash-clears-previous-plaintext');
  mode = 'forbidden';
  await panel.getByRole('button', { name: 'Ouvrir la justification vérifiée' }).click();
  await panel.getByText('Justification inaccessible ou altérée : aucun contenu affiché.').waitFor();
  assert.equal(await panel.getByTestId('partner-justification').count(), 0); check('authorization-error-never-renders-private-detail');
  await page.goto(`http://org-a.localhost:${server.address().port}/#/chronologie?p=${pub}`);
  const picker = page.getByTestId('assessment-versions').getByLabel('Version des évaluations');
  await picker.selectOption('1');
  panel = page.getByTestId('partner-assessments');
  await panel.getByRole('heading', { name: 'Évaluations des partenaires — v1' }).waitFor();
  mode = 'defer';
  const requested = page.waitForRequest(request => request.url().endsWith(`/${a}/justification`));
  await panel.getByRole('button', { name: 'Ouvrir la justification vérifiée' }).click();
  await requested;
  await picker.selectOption('2');
  await panel.getByRole('heading', { name: 'Évaluations des partenaires — v2' }).waitFor();
  while (!release) await page.evaluate(() => new Promise(resolve => requestAnimationFrame(resolve)));
  const finished = page.waitForResponse(response => response.url().includes('/versions/1/assessments/') && response.url().endsWith('/justification'));
  release(); await finished;
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  assert.equal(await panel.getByTestId('partner-justification').count(), 0);
  assert.equal(await panel.getByTestId('partner-opinion').count(), 1); check('late-detail-from-old-version-is-not-displayed');
  assert.deepEqual(errors, []); check('no-browser-errors');
  await mkdir('reports', { recursive: true });
  await writeFile('reports/us045-ui.json', JSON.stringify({ story: 'US-045',
    revision: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    topology: 'Compiled React, synthetic API responses, local browser', passed: true, checks }, null, 2) + '\n');
  console.log(`US-045 UI: ${checks.length} checks passed`);
} finally { release?.(); await browser.close(); await new Promise(resolve => server.close(resolve)); }
