const {test,expect}=require('@playwright/test');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const net=require('node:net');
const {Resolver}=require('node:dns').promises;
let processHandle,dir,url,dnsPort;
async function freePort(){const s=net.createServer();await new Promise(resolve=>s.listen(0,'127.0.0.1',resolve));const port=s.address().port;await new Promise(resolve=>s.close(resolve));return port;}
test.beforeAll(async()=>{
  dir=fs.mkdtempSync(path.join(os.tmpdir(),'daumblock-browser-'));
  fs.writeFileSync(path.join(dir,'config.json'),JSON.stringify({version:1,lists:[]}),{mode:0o600});
  dnsPort=await freePort();
  const binary=path.resolve(__dirname,'../../build/daumblock');
  processHandle=spawn(binary,['serve','--data',dir,'--dns','127.0.0.1:'+dnsPort,'--http','127.0.0.1:0'],{stdio:['ignore','ignore','pipe']});
  let logs='';
  await new Promise((resolve,reject)=>{
    const timer=setTimeout(()=>reject(new Error('Server did not start: '+logs)),15000);
    processHandle.once('exit',code=>{clearTimeout(timer);reject(new Error('Server exited '+code+': '+logs));});
    processHandle.stderr.on('data',chunk=>{logs+=chunk.toString();const match=logs.match(/panel=(http:\/\/127\.0\.0\.1:\d+)/);if(match){url=match[1];clearTimeout(timer);resolve();}});
  });
});
test.afterAll(async()=>{
  if(processHandle?.exitCode===null){await new Promise((resolve,reject)=>{const timer=setTimeout(()=>{processHandle.kill('SIGKILL');reject(new Error('Server failed to stop gracefully'));},10000);processHandle.once('exit',code=>{clearTimeout(timer);if(code===0)resolve();else reject(new Error('Shutdown status '+code));});processHandle.kill('SIGTERM');});}
  if(dir)fs.rmSync(dir,{recursive:true,force:true});
});
test('Linux setup, DNS block, query log, settings, and account logout',async({page})=>{
  const errors=[];page.on('pageerror',error=>errors.push(error.message));
  await page.goto(url);
  await expect(page.locator('#view-setup')).toBeVisible();
  await page.fill('#su-user','admin');await page.fill('#su-pass','test-only-password-123');await page.fill('#su-pass2','test-only-password-123');
  await page.locator('#setup-step-1 button.btn-primary').click();
  await expect(page.locator('#view-app')).toBeVisible();
  await expect(page.locator('#tab-dashboard [data-linux-status]')).toContainText('porta '+dnsPort);
  await expect(page.locator('.sb-ip-box')).toContainText('Porta '+dnsPort);
  await page.locator('#sb-nav [data-tab="privacy"]').click();
  // Use the panel's authenticated API, then verify its actual rendered rule UI.
  const response=await page.request.post(url+'/api/rules/add',{headers:{'X-Requested-With':'DaUmBlock'},form:{type:'deny',domain:'ads.example'}});
  expect(response.status()).toBe(200);
  await page.locator('#sb-nav [data-tab="parental"]').click();
  await expect(page.locator('#deny-list')).toContainText('ads.example');
  const resolver=new Resolver();resolver.setServers(['127.0.0.1:'+dnsPort]);
  expect(await resolver.resolve4('ads.example')).toEqual(['0.0.0.0']);
  await page.locator('#sb-nav [data-tab="querylog"]').click();
  await expect(page.locator('#ql-body')).toContainText('ads.example');
  await expect(page.locator('#ql-body')).toContainText('Bloqueado');
  await page.locator('#sb-nav [data-tab="devices"]').click();
  await expect(page.locator('#devices-grid')).toContainText('127.0.0.1');
  await page.locator('#sb-nav [data-tab="settings"]').click();
  await expect(page.locator('#set-doh1')).toHaveValue('https://dns.adguard-dns.com/dns-query');
  for(const tab of ['net','data','sys','guide','dns']){await page.locator('#cs-'+tab).click();await expect(page.locator('#cfg-'+tab)).toBeVisible();}
  await page.locator('#cs-net').click();
  await expect(page.locator('#cfg-net')).toContainText('Configure IP, Ethernet e Wi-Fi no sistema operacional');
  await page.locator('#cs-sys').click();
  await expect(page.getByRole('button',{name:'Reiniciar ESP32',exact:true})).toHaveCount(0);
  await page.locator('#sb-nav [data-tab="dashboard"]').click();
  await expect(page.locator('#k-blocked')).not.toHaveText('0');
  await page.screenshot({path:path.resolve(__dirname,'../../build/panel-linux.png'),fullPage:true});
  await page.evaluate(()=>logout());
  await expect(page.locator('#view-login')).toBeVisible();
  expect(errors).toEqual([]);
});
