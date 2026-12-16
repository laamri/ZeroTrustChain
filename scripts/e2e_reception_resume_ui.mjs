// US-058: real compiled React, synthetic API responses, no real user data.
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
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
await new Promise(resolve => server.listen(5188, '127.0.0.1', resolve));
const browser = await chromium.launch({ headless: true, channel: process.env.ZTC_BROWSER_CHANNEL ?? 'msedge' });
const pub = { publication_id: '0x' + '12'.repeat(32), version: 1, status: 'active',
  author_org_id: '0x' + '22'.repeat(32), ciphertext_hash: '0x' + '33'.repeat(32),
  tx: { tx_hash: '0x' + '44'.repeat(32), block_number: 9 } };
let task = { import_id: '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b', state: 'fetched' }, retries = 0, starts = 0;
const errors = [];
try {
  const page = await browser.newPage();
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', route => {
    const p = new URL(route.request().url()).pathname;
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (p.endsWith('/auth/session')) return json({ user_id: 'test', role: 'contributor', org_id: '0x' + '11'.repeat(32) });
    if (p === '/api/v1/sharing/catalog') return json({ items: [{ publication: pub }] });
    if (p.includes('/catalog/')) return json({ publication: pub, producer: { display_name: 'Synthetic B', available: true } });
    if (p === '/api/v1/sharing/receptions') {
      if (route.request().method() === 'POST') starts++;
      return json({ items: [task] });
    }
    if (p.endsWith('/retry')) { retries++; task = { ...task, state: 'verified', verification: { match: true } }; return json(task, 202); }
    return json({ code: 'NOT_FOUND' }, 404);
  });
  const open = async () => {
    await page.goto('http://org-a.localhost:5188/#/catalogue');
    await page.getByRole('button', { name: 'Ouvrir la fiche' }).click();
  };
  await open();
  await page.getByTestId('reception').getByText('Récupérée', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Reprendre la réception' }).click();
  await page.getByTestId('reception').getByText('Vérifiée', { exact: true }).waitFor();
  await page.reload();
  await page.getByRole('button', { name: 'Ouvrir la fiche' }).click();
  await page.getByTestId('reception').getByText('Vérifiée', { exact: true }).waitFor();
  task = { ...task, state: 'imported' };
  await page.reload();
  await page.getByRole('button', { name: 'Ouvrir la fiche' }).click();
  await page.getByRole('button', { name: 'Consulter la réception importée' }).waitFor();
  assert.equal(starts, 0); assert.equal(retries, 1); assert.deepEqual(errors, []);
  console.log('US-058 UI: durable fetched/verified/imported states, same-task retry and reload: OK');
} finally { await browser.close(); await new Promise(resolve => server.close(resolve)); }
