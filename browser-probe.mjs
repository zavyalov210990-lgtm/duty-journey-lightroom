// Bounded anonymous Adobe Web feasibility probe. No credentials, photos, screenshots or user data.
import {spawn} from 'node:child_process';
import {readFileSync,openSync,closeSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
const mb=x=>Math.round(x/1048576);
function mem(){
 for(const p of ['/sys/fs/cgroup/memory.current','/sys/fs/cgroup/memory/memory.usage_in_bytes']){
  try{const n=Number(readFileSync(p,'utf8').trim());if(Number.isFinite(n))return n;}catch{}
 }
 return null;
}
function safeEnv(){
 const out={PLAYWRIGHT_BROWSERS_PATH:'0'};
 for(const k of ['PATH','HOME','TMPDIR','TMP','TEMP','LD_LIBRARY_PATH','LANG','LC_ALL','FONTCONFIG_PATH','XDG_CACHE_HOME','XDG_RUNTIME_DIR'])if(process.env[k])out[k]=process.env[k];
 return out;
}
if(process.argv.includes('--serve')){
 await import('./server.mjs');
 // At most once per running container. No exposed endpoint or persistent process.
 try{
  closeSync(openSync('/tmp/duty-journey-browser-probe-web-v4','wx',0o600));
  const baseline=mem();
  if(baseline!==null&&baseline>240*1048576){console.log('BROWSER_PROBE '+JSON.stringify({ok:false,reason:'baseline_memory_too_high',baseline_mb:mb(baseline)}));}
  else{
   const child=spawn(process.execPath,[fileURLToPath(import.meta.url)],{env:safeEnv(),stdio:['ignore','inherit','inherit'],detached:true});
   const stop=()=>{try{process.kill(-child.pid,'SIGKILL');}catch{}};
   const watchdog=setTimeout(stop,40000);watchdog.unref();
   const limit=setInterval(()=>{const n=mem();if(n!==null&&n>420*1048576){console.log('BROWSER_PROBE '+JSON.stringify({ok:false,reason:'memory_budget_exceeded',memory_mb:mb(n)}));stop();}},200);limit.unref();
   child.on('error',()=>{clearTimeout(watchdog);clearInterval(limit);console.log('BROWSER_PROBE {"ok":false,"reason":"child_start_failed"}');});
   child.on('exit',(code,signal)=>{clearTimeout(watchdog);clearInterval(limit);if(code!==0)console.log('BROWSER_PROBE_EXIT '+JSON.stringify({code,signal}));});
  }
 }catch(e){if(e.code!=='EEXIST')console.log('BROWSER_PROBE {"ok":false,"reason":"setup_failed"}');}
}else{
 let browser,peak=mem(),timer;
 try{
  process.env.PLAYWRIGHT_BROWSERS_PATH='0';
  const {chromium}=await import('playwright');
  timer=setInterval(()=>{const n=mem();if(n!==null)peak=Math.max(peak??0,n);},200);timer.unref();
  // External websites must run with Chromium's OS sandbox. Never fall back to --no-sandbox.
  browser=await chromium.launch({headless:true,chromiumSandbox:true,timeout:12000,env:safeEnv(),args:['--disable-dev-shm-usage']});
  const context=await browser.newContext({viewport:{width:1024,height:768},acceptDownloads:false,serviceWorkers:'block'});
  const allowed=['adobe.com','adobelogin.com','adobe.io','adobestatic.com','adobeccstatic.com','adobecqms.net','adobe.net','adobeassets.com','adobess.com','d3gnp5fs6fu2h7.cloudfront.net','use.typekit.net'];
  const permitted=url=>{try{const u=new URL(url);return u.protocol==='https:'&&!u.username&&!u.password&&(!u.port||u.port==='443')&&allowed.some(d=>u.hostname===d||u.hostname.endsWith('.'+d));}catch{return false;}};
  const blocked=new Set(), failed=new Set(), scriptErrors=[];
  const hostname=x=>{try{return new URL(x).hostname;}catch{return 'unknown';}};
  context.on('requestfailed',r=>failed.add(hostname(r.url())));
  await context.route('**/*',async route=>{
   const req=route.request();
   if(!permitted(req.url())||!['GET','HEAD','OPTIONS'].includes(req.method())){blocked.add(hostname(req.url()));return route.abort();}
   return route.continue();
  });
  const page=await context.newPage();
  page.setDefaultTimeout(6000);
  page.on('pageerror',e=>{if(scriptErrors.length<5)scriptErrors.push(e.name);});
  const response=await page.goto('https://lightroom.adobe.com/',{waitUntil:'domcontentloaded',timeout:18000});
  await page.waitForFunction(()=>document.body&&(document.body.innerText.trim().length>20||document.querySelector('input,button,canvas')),{},{timeout:8000}).catch(()=>{});
  const state=await page.evaluate(()=>{
   const t=(document.body?.innerText||'').slice(0,20000);
   const cv=document.createElement('canvas');
   let gl=false;try{gl=!!(cv.getContext('webgl2')||cv.getContext('webgl'));}catch{}
   return {body_text_length:t.length,element_count:document.querySelectorAll('*').length,script_count:document.scripts.length,sign_in_text:/sign in|log in|continue with|войти|connexion/i.test(t),unsupported_text:/unsupported browser|browser not supported|not compatible/i.test(t),webgl:gl,canvas_count:document.querySelectorAll('canvas').length};
  });
  const host=new URL(page.url()).hostname;
  console.log('LIGHTROOM_WEB_PROBE '+JSON.stringify({ok:true,status:response?.status()??null,host,chromium:browser.version(),sandbox:true,peak_container_mb:peak===null?null:mb(peak),...state,blocked_hosts:[...blocked].slice(0,30),failed_hosts:[...failed].slice(0,30),script_error_types:scriptErrors,screenshot_bytes:(await page.screenshot({type:'png',timeout:6000})).length,authenticated:false,edited:false}));
  await context.close();
 }catch(e){
  const msg=String(e?.message||'');
  const reason=/sandbox|namespace|operation not permitted/i.test(msg)?'chromium_sandbox_unavailable':/timeout/i.test(msg)?'timeout':'launch_or_navigation_failed';
  console.log('LIGHTROOM_WEB_PROBE '+JSON.stringify({ok:false,reason,peak_container_mb:peak===null?null:mb(peak),authenticated:false,edited:false}));
 }finally{clearInterval(timer);if(browser)await browser.close().catch(()=>{});}
}
