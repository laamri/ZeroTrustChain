import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdirSync } from 'node:fs';
const { chromium } = createRequire('/app/package.json')('playwright');
const args = ['--no-sandbox', '--disable-dev-shm-usage',
  `--host-resolver-rules=MAP org-a.localhost ${process.env.EDGE_IP}`];
const browser = await chromium.launch({ headless: true, executablePath: chromium.executablePath(), args });
try {
  const page = await browser.newPage(); // Vérification TLS par défaut, CA dans NSS.
  const response = await page.goto('https://org-a.localhost:8445/');
  assert.equal(response.status(), 200);
  await page.locator('input[type="password"]').waitFor();
  const security = await response.securityDetails();
  assert.equal(security.issuer, 'ZeroTrustChain recipe local CA');
  console.log(`Navigateur HTTPS : interface rendue, chaîne vérifiée (${security.protocol}) : OK`);
} finally { await browser.close(); }

mkdirSync('/tmp/ztc-untrusted', { recursive: true });
const untrusted = await chromium.launch({ headless: true, executablePath: chromium.executablePath(), args,
  env: { ...process.env, HOME: '/tmp/ztc-untrusted' } });
try {
  const page = await untrusted.newPage();
  await assert.rejects(page.goto('https://org-a.localhost:8445/'), /ERR_CERT_AUTHORITY_INVALID/);
  console.log('Navigateur sans CA : certificat refusé : OK');
} finally { await untrusted.close(); }
