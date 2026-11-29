// Isolated local-only feasibility test. No Adobe tokens, remote URLs, screenshots or user data.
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
  closeSync(openSync('/tmp/duty-journey-browser-probe-v1','wx',0o600));
  const baseline=mem();
  if(baseline!==null&&baseline>240*1048576){console.log('BROWSER_PROBE '+JSON.stringify({ok:false,reason:'baseline_memory_too_high',baseline_mb:mb(baseline)}));}
  else{
   const child=spawn(process.execPath,[fileURLToPath(import.meta.url)],{env:safeEnv(),stdio:['ignore','inherit','inherit'],detached:true});
   const stop=()=>{try{process.kill(-child.pid,'SIGKILL');}catch{}};
   const watchdog=setTimeout(stop,30000);watchdog.unref();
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
  browser=await chromium.launch({headless:true,timeout:12000,env:safeEnv(),args:['--disable-dev-shm-usage','--disable-gpu']});
  const context=await browser.newContext({offline:true,viewport:{width:640,height:480},acceptDownloads:false});
  await context.route('**/*',route=>route.abort());
  const page=await context.newPage();page.setDefaultTimeout(5000);
  await page.setContent('<label for="exposure">Exposure</label><input id="exposure" type="range" min="-5" max="5" step="0.1" value="0">');
  const slider=page.getByRole('slider',{name:'Exposure'});
  await slider.focus();await slider.press('ArrowRight');
  const value=await slider.inputValue();
  if(Number(value)!==0.1)throw Error('slider verification failed');
  const bytes=(await page.screenshot({type:'jpeg',quality:60})).length;
  await context.close();
  console.log('BROWSER_PROBE '+JSON.stringify({ok:true,chromium:browser.version(),synthetic_slider_value:value,screenshot_bytes:bytes,peak_container_mb:peak===null?null:mb(peak),adobe_login:false,adobe_edit:false}));
 }catch(e){
  const first=String(e?.message||'unknown').split('\n').slice(0,4).join(' ').slice(0,600);
  console.log('BROWSER_PROBE '+JSON.stringify({ok:false,reason:first,peak_container_mb:peak===null?null:mb(peak)}));
 }finally{clearInterval(timer);if(browser)await browser.close().catch(()=>{});}
}
