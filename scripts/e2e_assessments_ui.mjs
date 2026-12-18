// US-044: compiled React and synthetic API responses. No operator accounts, tokens or data.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import http from 'node:http';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const modulePath = process.env.ZTC_PLAYWRIGHT_MODULE ?? 'playwright';
const { chromium } = await import(path.isAbsolute(modulePath) ? pathToFileURL(modulePath).href : modulePath);
const root = path.resolve('web/dist');
const server = http.createServer(async (req, res) => {
  const pathname = new URL(req.url, 'http://localhost').pathname;
  const file = path.resolve(root, '.' + (pathname === '/' ? '/index.html' : pathname));
  if (!file.startsWith(root + path.sep)) { res.writeHead(404).end(); return; }
  try {
    res.setHeader('Content-Type', file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html');
    res.end(await readFile(file));
  } catch { res.writeHead(404).end(); }
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await chromium.launch({ headless: true, channel: process.env.ZTC_BROWSER_CHANNEL ?? 'msedge' });
const pub = { publication_id: '0x' + '12'.repeat(32), version: 1, status: 'active',
  author_org_id: '0x' + '22'.repeat(32), ciphertext_hash: '0x' + '33'.repeat(32),
  tx: { tx_hash: '0x' + '44'.repeat(32), block_number: 9 } };
const org = '0x' + '11'.repeat(32);
const observation = 'Observation synthétique : indicateur encore indéterminé. <script>window.assessmentInjected=true</script>';
let task = null, lostReply = true, denyDetail = true, role = 'contributor';
const submissions = [], errors = [], checks = [];
const check = name => checks.push({ scenario: name, passed: true });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1100 } });
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', route => {
    const url = new URL(route.request().url()), p = url.pathname;
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    const reception = { import_id: '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b', state: 'verified', verification: { match: true } };
    if (p.endsWith('/auth/session')) return json({ user_id: 'synthetic', role, org_id: org });
    if (p === '/api/v1/sharing/catalog') return json({ items: [{ publication: pub }] });
    if (p.includes('/catalog/')) return json({ publication: pub, producer: { display_name: 'Producteur synthétique', available: true } });
    if (p === '/api/v1/sharing/receptions') return json({ items: [reception] });
    if (p.includes('/receptions/') && p.endsWith('/preview')) return json({
      integrity: { computed_sha256: pub.ciphertext_hash, note: 'Intégrité vérifiée ; véracité non prouvée.' },
      provenance: { producer_org_id: pub.author_org_id, version: pub.version, tx_hash: pub.tx.tx_hash },
      restrictions: { tlp: 'amber', misp_distribution: '0' },
      announced: { threat_level_id: 4, analysis: 0, attack_techniques: [] },
      content: { info: 'Renseignement synthétique de recette', attributes: [] },
    });
    if (p.includes('/receptions/') && p.endsWith('/comparison')) return json({ requires_acceptance: false, previous: null });
    if (p.includes('/receptions/')) return json(reception);
    if (p.endsWith('/justification')) return denyDetail ? json({ code: 'HASH_MISMATCH' }, 409) : json({ justification: observation });
    if (p === '/api/v1/sharing/assessments') {
      if (route.request().method() === 'GET') return task ? json(task) : json({ code: 'NOT_FOUND' }, 404);
      const body = route.request().postDataJSON(), key = route.request().headers()['idempotency-key'];
      submissions.push({ key, body });
      task ??= { operation_id: key, publication_id: pub.publication_id, version: pub.version, assessor_org_id: org,
        verdict: body.verdict, confidence: body.confidence, state: pub.version === 1 ? 'submitted' : 'reverted',
        tx: { tx_hash: '0x' + 'ab'.repeat(32) } };
      if (lostReply) { lostReply = false; return route.abort('failed'); }
      return json(task, submissions.length > 1 ? 200 : 202);
    }
    if (p.includes('/assessments/')) return json(task);
    return json({ code: 'NOT_FOUND' }, 404);
  });
  const open = async () => {
    await page.goto('about:blank');
    await page.goto(`http://org-a.localhost:${server.address().port}/#/catalogue`);
    await page.getByRole('button', { name: 'Ouvrir la fiche' }).click();
    await page.getByRole('button', { name: 'Reprendre la réception', exact: true }).click();
    await page.getByTestId('assessment-panel').waitFor();
  };
  await open();
  const panel = page.getByTestId('assessment-panel');
  await panel.getByLabel('Observations et justification').fill(observation);
  await panel.getByLabel('Confiance de votre évaluation').fill('35');
  await panel.getByRole('button', { name: 'Soumettre mon évaluation' }).click();
  await panel.getByRole('button', { name: 'Reprendre la même demande' }).waitFor();
  await panel.getByRole('button', { name: 'Reprendre la même demande' }).click();
  await panel.getByText('Transaction en attente', { exact: true }).waitFor();
  assert.equal(submissions.length, 2); assert.deepEqual(submissions[0], submissions[1]);
  check('lost-reply-reuses-same-key-and-body');
  assert.equal(await panel.getByRole('button', { name: 'Ouvrir ma justification vérifiée' }).count(), 0);
  check('submitted-never-displays-confirmed-justification');
  await open();
  await panel.getByText('Transaction en attente', { exact: true }).waitFor();
  assert.equal(submissions.length, 2); check('reload-restores-same-task-without-new-post');
  task = { ...task, state: 'confirmed', tx: { ...task.tx, block_number: 12, confirmed_at: '2026-12-18T12:00:00Z' } };
  await panel.getByRole('button', { name: 'Actualiser mon évaluation' }).click();
  await panel.getByText('Avis confirmé', { exact: true }).waitFor();
  check('only-receipt-confirmation-displays-attributed-opinion');
  await panel.getByRole('button', { name: 'Ouvrir ma justification vérifiée' }).click();
  await panel.getByText('Justification inaccessible ou altérée : aucun contenu affiché.').waitFor();
  assert.equal(await panel.getByText(observation, { exact: true }).count(), 0);
  check('rejected-integrity-detail-is-not-rendered');
  denyDetail = false;
  await panel.getByRole('button', { name: 'Ouvrir ma justification vérifiée' }).click();
  await panel.getByText(observation, { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.assessmentInjected), undefined);
  check('synthetic-detail-rendered-as-text-without-script-execution');
  await mkdir('Docs/evidence/US-044', { recursive: true });
  await panel.screenshot({ path: 'Docs/evidence/US-044/assessment-confirmed.png' });
  pub.version = 2; task = null;
  await open();
  await panel.getByLabel('Observations et justification').fill(observation);
  await panel.getByRole('button', { name: 'Soumettre mon évaluation' }).click();
  await panel.getByText('Transaction rejetée : avis non confirmé', { exact: true }).waitFor();
  assert.equal(await panel.getByText('Avis confirmé', { exact: true }).count(), 0);
  check('revert-is-visible-without-false-success');
  role = 'reader';
  await page.goto('about:blank');
  await page.goto(`http://org-a.localhost:${server.address().port}/#/catalogue`);
  await page.getByRole('button', { name: 'Ouvrir la fiche' }).click();
  assert.equal(await panel.count(), 0); check('reader-does-not-see-submission-form');
  assert.deepEqual(errors, []); check('no-browser-errors');
  await mkdir('reports', { recursive: true });
  await writeFile('reports/us044-ui.json', JSON.stringify({ story: 'US-044',
    revision: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    topology: 'Compiled React, synthetic API responses, local browser', passed: true, checks }, null, 2) + '\n');
  console.log(`US-044 UI: ${checks.length} checks passed`);
} finally { await browser.close(); await new Promise(resolve => server.close(resolve)); }
