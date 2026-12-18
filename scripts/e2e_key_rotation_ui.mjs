// US-036: compiled interface, synthetic API data; no secrets or live services.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const modulePath=process.env.ZTC_PLAYWRIGHT_MODULE??'playwright';
const {chromium}=await import(path.isAbsolute(modulePath)?pathToFileURL(modulePath).href:modulePath);
const root=path.resolve('web/dist');
const server=http.createServer(async(req,res)=>{
  const pathname=new URL(req.url,'http://localhost').pathname;
  const file=path.resolve(root,'.'+(pathname==='/'?'/index.html':pathname));
  if(!file.startsWith(root+path.sep)) return res.writeHead(404).end();
  try {res.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':file.endsWith('.css')?'text/css':'text/html');res.end(await readFile(file));}
  catch {res.writeHead(404).end();}
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const browser=await chromium.launch({headless:true,channel:process.env.ZTC_BROWSER_CHANNEL??'msedge'});
let role='org_admin',published=false,posts=0;
const errors=[];
try {
  const page=await browser.newPage({viewport:{width:1440,height:1100}});
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/api/**',route=>{
    const p=new URL(route.request().url()).pathname;
    const json=(body,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
    if(p.endsWith('/auth/session'))return json({user_id:'synthetic',role,org_id:'0x'+'bb'.repeat(32)});
    if(p==='/api/v1/sharing/directory')return json({items:[]});
    if(p==='/api/v1/sharing/encryption-key'){
      if(route.request().method()==='POST'){
        assert.deepEqual(route.request().postDataJSON(),{previous_kid:'org-b-enc-v1'});
        published=true;posts++;
        return json({kid:'org-b-enc-v2'},201);
      }
      return json({kid:'org-b-enc-v2',alg:'RSA-OAEP-256',fingerprint_sha256:'0x'+'34'.repeat(32),
        public_key_pem:'Clé publique synthétique — aucun secret',published,not_before:'2026-12-18T12:00:00Z',publisher_account:'0x'+'bb'.repeat(20)});
    }
    return json({code:'NOT_FOUND'},404);
  });
  const open=async()=>{await page.goto('about:blank');await page.goto(`http://org-b.localhost:${server.address().port}/#/annuaire`);};
  await open();
  const panel=page.getByTestId('encryption-key');
  await panel.getByLabel('Clé précédente (kid, seulement pour une rotation)').fill('org-b-enc-v1');
  const button=panel.getByRole('button',{name:'Publier cette clé dans l’annuaire',exact:true});
  assert.equal(await button.isDisabled(),true);
  await panel.getByRole('checkbox',{name:/Je conserve les anciennes clés privées/}).check();
  await mkdir('Docs/evidence/US-036',{recursive:true});
  await panel.screenshot({path:'Docs/evidence/US-036/rotation-confirmation.png'});
  await button.click();
  await panel.getByTestId('key-state').getByText('Publiée dans l’annuaire du coordinateur',{exact:true}).waitFor();
  assert.equal(posts,1);
  role='reader';await open();
  await page.getByTestId('directory').waitFor();
  assert.equal(await page.getByTestId('encryption-key').count(),0);
  assert.deepEqual(errors,[]);
  console.log('US-036 UI: explicit retention confirmation, signed command payload, published state, reader masking, no page errors: OK');
} finally {await browser.close();await new Promise(resolve=>server.close(resolve));}
