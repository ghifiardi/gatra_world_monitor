import { chromium } from 'playwright';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('restricted view, live data, sign out and failure states', async t=>{
 const browser=await chromium.launch({channel:'chrome'});
 t.after(()=>browser.close());
 const page=await browser.newPage({serviceWorkers:'block'});
 page.setDefaultTimeout(4000);
 const host='https://worldmonitor-gatra.vercel.app';
 let state=401;
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 await page.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());
   if(url.pathname.endsWith('/v6')){
     assert.equal(req.headers().authorization,'Bearer test');
     const now=Date.now();
     return route.fulfill({status:typeof state==='number'?state:200,
       headers:{'Access-Control-Allow-Origin':host,'Access-Control-Allow-Headers':'Authorization'},
       json:{now,end:now,latest:state==='empty'?0:now-(state==='stale'?500000:5000),
        countries:state==='empty'?{}:{ID:{n:20,bots:4,ai_n:0}}}});
   }
   const body=await readFile(new URL('../../public'+url.pathname,import.meta.url),'utf8');
   await route.fulfill({body:body.replace("connect-src 'self'", "connect-src 'self' https://example.test").replace("const api='';","const api='https://example.test/v6';"),
     contentType:url.pathname.endsWith('.html')?'text/html':url.pathname.endsWith('.js')?'text/javascript':'application/json'});
 });
 await page.goto(host+'/watch-v6.html');
 for(const [mode,expected] of [[401,'SIGNED OUT'],['live','LIVE'],['stale','STALE'],['empty','NO EVENTS'],[503,'DISCONNECTED']]){
   state=mode;
   await page.fill('#secret','test');await page.click('#login button');
   if(mode===401)await page.waitForSelector('#error:not(:empty)');
   await page.locator('#status').filter({hasText:expected}).waitFor();
   if(mode==='live'){
     await page.click('svg circle');assert.equal(await page.inputValue('#country'),'ID');
     await page.locator('#metrics button').nth(3).click();
     assert.match(await page.textContent('#title'),/AI markers/);
   }
   if(mode!==401)await page.click('#logout');
   assert.equal(await page.textContent('#metrics'),'');
   assert.equal(await page.inputValue('#secret'),'');
 }
 assert.deepEqual(errors,[]);
});
