// Private, single-use remote login window. No credentials in configuration, logs or storageState.
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {makeCheckpoint,lookupCheckpoint,restoreCheckpoint,checkpointStatus,checkpointForRender,clearVolatileCheckpoint} from './session-backup.mjs';
const rand=()=>randomBytes(32).toString('base64url');
const hash=x=>createHash('sha256').update(x).digest('hex');
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const COOKIE='__Host-djlr_browser';
const attrs='; Path=/; Secure; HttpOnly; SameSite=Strict';
const clear=COOKIE+'=; Max-Age=0'+attrs;
const W=300,H=300;
const AUTH=['adobe.com','adobelogin.com'];
const RES=[...AUTH,'adobe.io','adobestatic.com','adobeccstatic.com','adobecqms.net','adobe.net','adobeassets.com','adobess.com','d3gnp5fs6fu2h7.cloudfront.net','use.typekit.net','p.typekit.net'];
let current=null,closing=null,lastFailure=null;
function logStage(stage){const {total,working}=memoryDetails();console.log('WEB_STAGE '+JSON.stringify({stage,working_mb:working===null?null:Math.round(working/1048576),total_mb:total===null?null:Math.round(total/1048576)}));}
const origin=()=>new URL(process.env.RENDER_EXTERNAL_URL).origin;
function matchUrl(raw,domains){
 try{const u=new URL(raw);return u.protocol==='https:'&&!u.username&&!u.password&&(!u.port||u.port==='443')&&domains.some(d=>u.hostname===d||u.hostname.endsWith('.'+d));}catch{return false;}
}
function memoryDetails(){
 for(const [usage,stat] of [['/sys/fs/cgroup/memory.current','/sys/fs/cgroup/memory.stat'],['/sys/fs/cgroup/memory/memory.usage_in_bytes','/sys/fs/cgroup/memory/memory.stat']]){
  try{const total=Number(readFileSync(usage,'utf8').trim());if(!Number.isFinite(total)||total<0)continue;
   let reclaim=0;try{const lines=readFileSync(stat,'utf8');const field=lines.match(/^total_inactive_file\s+(\d+)$/m)||lines.match(/^inactive_file\s+(\d+)$/m);reclaim=field?Math.min(total,Number(field[1])):0;}catch{}
   return {total,working:Math.max(0,total-reclaim)};
  }catch{}
 }
 return {total:null,working:null};
}
function memory(){return memoryDetails().working;}
function browserEnv(){const o={PLAYWRIGHT_BROWSERS_PATH:'0'};for(const k of ['PATH','HOME','TMPDIR','TMP','TEMP','LD_LIBRARY_PATH','LANG','LC_ALL','FONTCONFIG_PATH','XDG_CACHE_HOME','XDG_RUNTIME_DIR'])if(process.env[k])o[k]=process.env[k];return o;}
async function end(s,reason='closed_by_user'){
 if(!s||s.phase==='closed')return;
 console.log('WEB_SESSION_END '+JSON.stringify({reason,phase:s.phase,peak_mb:s.peak==null?null:Math.round(s.peak/1048576)}));
 if(current===s)current=null;
 if(s.cookie)lastFailure={cookie:s.cookie,reason,expires:Date.now()+600000};
 clearInterval(s.timer);clearInterval(s.autoTimer);s.finishedCookie=null;s.phase='closed';s.ticket=null;s.cookie=null;s.resumeUrl=null;s.parked=false;
 const task=(async()=>{if(s.launchPromise)await s.launchPromise.catch(()=>{});if(s.browser)await s.browser.close().catch(()=>{});})();
 closing=task;
 try{await task;}finally{if(closing===task)closing=null;logStage('browser_closed');}
}
function alive(){
 const s=current;
 if(s&&Date.now()>=s.expires){void end(s,'expired');return null;}
 return s;
}
function summary(s){return {phase:s?.phase??'none',expires_at:s?new Date(s.expires).toISOString():null,user_confirmed_login:s?.phase==='handed_off',account_verified:false,edits_performed:s?.editAttempted??false,peak_memory_mb:s?.peak==null?null:Math.round(s.peak/1048576),browser_parked:!!s?.parked,storage:'encrypted checkpoint if saved; live browser is temporary'};}
function guard(s){
 s.timer=setInterval(()=>{const {total,working}=memoryDetails();if(working!==null)s.peak=Math.max(s.peak??0,working);if(Date.now()>=s.expires)void end(s,'expired');else if(working!==null&&working>400*1048576||total!==null&&total>465*1048576){console.log('WEB_MEMORY_GUARD '+JSON.stringify({working_mb:working===null?null:Math.round(working/1048576),total_mb:total===null?null:Math.round(total/1048576)}));void end(s,'memory_guard');}},250);s.timer.unref();
}
function coldSession(owner){
 if(closing)return null;
 const existing=alive();
 if(existing)return existing.owner===owner&&existing.phase==='handed_off'?existing:null;
 const backup=lookupCheckpoint(owner);if(!backup)return null;
 const n=memory();if(n!==null&&n>240*1048576)return null;
 const data=restoreCheckpoint(owner,backup.blob);
 const s={owner,phase:'handed_off',ticket:null,cookie:null,expires:Date.now()+600000,peak:n,busy:false,parked:true,cold:true,resumeUrl:data.url,backupBlob:backup.blob};
 current=s;guard(s);return s;
}
export async function startWebLogin(owner,forceLogin=false){
 if(closing)await closing;
 const existing=alive();
 if(existing){if(existing.owner!==owner)return {error:'A browser session already exists.'};if(!forceLogin)return {...summary(existing),...checkpointStatus(owner),error:existing.phase==='handed_off'?undefined:'A browser session already exists. Finish or close it before starting another.'};await end(existing,'fresh_login_requested');}
 if(!forceLogin){const restored=coldSession(owner);if(restored)return {...summary(restored),...checkpointStatus(owner),login_link_required:false,restore_pending:true};}
 const n=memory();if(n!==null&&n>150*1048576)return {error:'Browser memory has not been released yet. Retry after cleanup.',working_mb:Math.round(n/1048576)};
 const ticket=rand(),s={owner,phase:'pending',ticket:hash(ticket),cookie:null,expires:Date.now()+1800000,peak:n,busy:false};
 current=s;
 guard(s);
 return {...summary(s),...checkpointStatus(owner),setup_url:origin()+'/web-login#'+ticket,expires_in_seconds:1800,note:'Single use. Open personally. Input travels over HTTPS through your Render service into the Adobe page. After explicit handoff a catalog-bound encrypted checkpoint may be created; plaintext state is never returned.'};
}
export function webLoginStatus(owner){const s=alive();return {...summary(s?.owner===owner?s:null),...checkpointStatus(owner)};}
export async function closeWebLogin(owner){const s=alive();if(s?.owner===owner)await end(s);clearVolatileCheckpoint(owner);return {closed:true,...checkpointStatus(owner)};}
export function exportWebBackup(owner){return checkpointForRender(owner);}
async function launch(s,storageState=null){
 process.env.PLAYWRIGHT_BROWSERS_PATH='0';
 const {chromium}=await import('playwright');
 logStage('before_chromium');
 const args=['--disable-dev-shm-usage','--disable-background-networking','--disable-features=BackForwardCache','--disable-gpu','--disk-cache-size=1048576','--media-cache-size=1048576','--js-flags=--max-old-space-size=96'];
 // Keep Chromium sandbox and origin isolation enabled; login does not need WebGL.
 if(!storageState)args.push('--disable-software-rasterizer');
 s.launchPromise=chromium.launch({headless:true,chromiumSandbox:true,timeout:18000,env:browserEnv(),args});
 const b=await s.launchPromise;
 s.browser=b;
 if(current!==s){await b.close();throw Error('expired');}
 logStage('chromium_ready');
 b.on('disconnected',()=>{if(current===s)void end(s,'browser_disconnected');});
 s.context=await b.newContext({viewport:{width:W,height:H},deviceScaleFactor:1,acceptDownloads:false,serviceWorkers:'block',...(storageState?{storageState}:{})});
 logStage('context_ready');
 s.context.setDefaultTimeout(6000);
 await s.context.route('**/*',route=>{
  const r=route.request(),u=r.url(),staticHost=matchUrl(u,['d3gnp5fs6fu2h7.cloudfront.net','use.typekit.net','p.typekit.net']);
  if(!matchUrl(u,RES)||staticHost&&(!['GET','HEAD'].includes(r.method())||r.isNavigationRequest()))return route.abort();
  // Preserve authentication frames and core scripts. Avoid gallery raster/media downloads until an editor is explicitly resumed.
  let lr=false;try{lr=new URL(r.frame().url()).hostname==='lightroom.adobe.com';}catch{}
  let preview=false;try{preview=/\/(?:renditions?|thumbnails?|previews?)(?:\/|$)|\.(?:jpg|jpeg|webp|avif|mp4)(?:$|\/)/i.test(new URL(u).pathname);}catch{}
  if(!s.allowEditorImages&&!r.isNavigationRequest()&&((lr&&['image','media'].includes(r.resourceType()))||(['fetch','xhr','image','media'].includes(r.resourceType())&&preview&&r.method()==='GET'&&matchUrl(u,['adobe.io','adobeassets.com','adobecqms.net'])))){s.skippedMedia=(s.skippedMedia||0)+1;return route.abort();}
  return route.continue();
 });
 s.context.on('page',p=>{
  p.on('dialog',d=>d.dismiss().catch(()=>{}));
  p.on('framenavigated',f=>{if(f===p.mainFrame()&&f.url()!=='about:blank'&&!matchUrl(f.url(),AUTH)){let destination;try{const u=new URL(f.url());destination={scheme:u.protocol,host:u.hostname};}catch{destination={scheme:'unknown',host:''};}console.log('WEB_NAV_BLOCK '+JSON.stringify(destination));void end(s,'navigation_outside_adobe');}});
  if(s.context.pages().length>3)void end(s,'too_many_pages');
 });
 const p=await s.context.newPage();logStage('page_created');
 if(storageState){s.cold=false;return;}
 await p.goto('https://lightroom.adobe.com/',{waitUntil:'commit',timeout:20000});
 if(current!==s)throw Error('expired');
 logStage('navigation_committed');
 // Do not wait for all Lightroom resources or start a second navigation automatically.
 // The user can choose the existing email sign-in control when the page is ready.
 s.phase='active';
 s.autoTimer=setInterval(()=>{if(s.autoSave&&s.phase==='active'&&!s.busy)void withBusy(s,async()=>{if(await confirmedCatalogPage(s,true))await finishHandoff(s);}).catch(()=>{});},1000);s.autoTimer.unref();
}
async function confirmedCatalogPage(s,automatic=false){
 let p;try{p=pageFor(s);}catch{return false;}
 const u=new URL(p.url());
 if(u.hostname!=='lightroom.adobe.com')return false;
 if(automatic&&!(u.pathname.split('/').includes(s.owner)||u.hash.split(/[\/?&=]/).includes(s.owner)))return false;
 for(const f of p.frames()){
  if(!matchUrl(f.url(),AUTH))continue;
  try{
   if(await f.locator('input[type=password]:visible,input[autocomplete=one-time-code]:visible,input[type=email]:visible').count())return false;
   if(await f.getByText(/^\s*(Verify your identity|Sign in or create an account|Continue with email|Sign in with email)\s*$/i).first().isVisible())return false;
  }catch{return false;}
 }
 if(automatic){
  const ready=await p.evaluate(()=>!!document.body&&document.readyState!=='loading'&&Array.from(document.querySelectorAll('button,a,[role=button],[role=link]')).some(e=>{const t=(e.getAttribute('aria-label')||e.textContent||'').trim();return /^(All Photos|Albums|My Photos|Add Photos|Все фотографии|Альбомы|Добавить фото)$/i.test(t)&&e.getBoundingClientRect().width>0;})).catch(()=>false);
  if(!ready)return false;
 }
 return true;
}
async function finishHandoff(s){
 const p=pageFor(s);
 s.finishedCookie=s.cookie;s.cookie=null;s.phase='handed_off';s.expires=Date.now()+600000;
 clearInterval(s.autoTimer);
 let backup={ready:false},parked=false;
 try{backup=await makeCheckpoint(s.owner,s.context,p.url());console.log('WEB_CHECKPOINT '+JSON.stringify({ready:true,mode:backup.mode}));}catch{console.log('WEB_CHECKPOINT {"ready":false}');}
 try{await parkBrowser(s);parked=true;}catch{await end(s,'park_failed');}
 return {ok:backup.ready||parked,browser_parked:parked,backup_ready:backup.ready};
}
// Park the same live browser context after the user hands it off. No cookies, passwords,
 // or storageState are exported, persisted, or returned to the assistant.
async function parkBrowser(s){
 if(current!==s||s.phase!=='handed_off'||s.parked)return;
 const p=pageFor(s),u=new URL(p.url());
 if(u.hostname!=='lightroom.adobe.com')throw Error('Not in Lightroom');
 s.resumeUrl=u.href;
 s.allowEditorImages=false;
 await p.goto('about:blank',{waitUntil:'domcontentloaded',timeout:5000});
 if(current!==s)throw Error('expired');
 s.parked=true;
 console.log('WEB_PARK '+JSON.stringify({ok:true,skipped_media:s.skippedMedia||0,working_mb:Math.round((memory()??0)/1048576)}));
}
async function resumeBrowser(s,assetId){
 if(s.cold){const data=restoreCheckpoint(s.owner,s.backupBlob);await launch(s,data.state);}
 if(!s.parked)return pageFor(s);
 if(!s.resumeUrl||!matchUrl(s.resumeUrl,['lightroom.adobe.com']))throw Error('No safe resume URL');
 const p=s.context.pages().filter(p=>!p.isClosed()).at(-1);
 if(!p||p.url()!=='about:blank')throw Error('Parked page unavailable');
 // Only load image/media resources if the previously user-selected editor URL matches the requested asset.
 const u=new URL(s.resumeUrl);
 s.allowEditorImages=u.pathname.split('/').includes(assetId)||u.hash.split(/[\/?&=]/).includes(assetId)||Array.from(u.searchParams.values()).includes(assetId);
 await p.goto(s.resumeUrl,{waitUntil:'domcontentloaded',timeout:18000});
 if(current!==s)throw Error('expired');
 s.parked=false;
 await p.waitForFunction(()=>document.body&&(document.body.innerText.trim().length>20||document.querySelector('input,button,canvas')),{},{timeout:8000}).catch(()=>{});
 return pageFor(s);
}
async function emailEntry(s,waitMs=6000){
 const until=Date.now()+waitMs;
 do{
  if(current!==s)return false;
  const p=pageFor(s);
  for(const f of p.frames()){
   if(!matchUrl(f.url(),AUTH))continue;
   try{
    const email=f.locator('a,button,[role=link],[role=button]').filter({hasText:/^\s*(Sign in or create an account|Continue with email|Sign in with email|Sign in)\s*$/i});
    const items=await email.all();
    for(const c of items){
     if(!await c.isVisible())continue;
     const link=await c.getAttribute('href');
     if(link){const dest=new URL(link,f.url());if(!matchUrl(dest.href,AUTH))continue;}
     if(!await c.evaluate(e=>!e.closest('[aria-disabled=true]')&&!e.disabled))continue;
     await c.scrollIntoViewIfNeeded({timeout:2000});
     await c.click({timeout:3000,noWaitAfter:true});
     return true;
    }
   }catch{}
  }
  if(Date.now()<until)await new Promise(r=>setTimeout(r,350));
 }while(Date.now()<until);
 return false;
}
export async function inspectWebEditor(owner,assetId){
 const s=alive()||coldSession(owner);if(!s||s.owner!==owner||s.phase!=='handed_off')return {data:{error:'User has not handed off a Lightroom browser session.'}};
 return withBusy(s,async()=>{
  const p=await resumeBrowser(s,assetId),u=new URL(p.url());
  if(u.hostname!=='lightroom.adobe.com')return {data:{error:'Not in Lightroom Web.'}};
  if(await p.locator('input[type=password]:visible').count())return {data:{error:'Login form still visible; no screenshot taken.'}};
  const matched=u.pathname.split('/').includes(assetId)||u.hash.split(/[\/?&=]/).includes(assetId)||Array.from(u.searchParams.values()).includes(assetId);
  const controls=await p.getByRole('slider').count();
  const exposure=await p.getByRole('slider',{name:/^(Exposure|Экспозиция)$/i}).count();
  const screenshot=await p.screenshot({type:'jpeg',quality:50,scale:'css',timeout:15000});
  return {data:{asset_url_matches:matched,sliders:controls,exposure_controls:exposure,user_confirmed_login:true,account_verified:false,edits_performed:!!s.editAttempted},screenshot};
 });
}
export async function testWebExposure(owner,assetId,delta){
 const s=alive()||coldSession(owner);if(!s||s.owner!==owner||s.phase!=='handed_off')return {error:'User has not handed off a Lightroom browser session.'};
 if(![0.1,-0.1].includes(delta))return {error:'Only a single 0.1 EV test is permitted.'};
 return withBusy(s,async()=>{
  if(s.editAttempted)return {error:'One edit attempt per session. Do not repeat automatically.'};
  const p=await resumeBrowser(s,assetId),u=new URL(p.url());
  const match=()=>{const v=new URL(p.url());return v.hostname==='lightroom.adobe.com'&&(v.pathname.split('/').includes(assetId)||v.hash.split(/[\/?&=]/).includes(assetId)||Array.from(v.searchParams.values()).includes(assetId));};
  if(!match()||await p.locator('input[type=password]:visible').count())return {error:'Exact target asset ID not verified in the Lightroom editor URL. No changes.'};
  const slider=p.getByRole('slider',{name:/^(Exposure|Экспозиция)$/i});
  if(await slider.count()!==1||!await slider.isVisible())return {error:'A unique visible Exposure slider was not found. No changes.'};
  const info=await slider.evaluate(e=>({native:e instanceof HTMLInputElement&&e.type==='range',step:Number(e.step),min:Number(e.min),max:Number(e.max),value:Number(e.value)}));
  if(!info.native||!Number.isFinite(info.value)||!Number.isFinite(info.step)||Math.abs(info.step-0.1)>0.00001||!Number.isFinite(info.min)||!Number.isFinite(info.max)||info.value+delta<info.min-0.000001||info.value+delta>info.max+0.000001||!match())return {error:'Exposure control or target not safely verified. No changes.'};
  s.editAttempted=true;
  await slider.focus();
  if(!match())return {error:'Target changed before adjustment. No keyboard adjustment sent.'};
  await slider.press(delta>0?'ArrowRight':'ArrowLeft');
  const after=Number(await slider.inputValue());
  return {asset_id:assetId,exposure_before:info.value,exposure_after:after,ui_verified:match()&&Math.abs(after-info.value-delta)<0.00001,cloud_sync_verified:false,edit_attempted:true,note:'Do not repeat automatically. Verify cloud settings separately.'};
 });
}
function pageFor(s){
 const p=s.context?.pages().filter(p=>!p.isClosed()).at(-1);
 if(!p||!matchUrl(p.url(),AUTH))throw Error('Adobe page unavailable');
 return p;
}
async function withBusy(s,fn){
 if(s.busy)throw Error('busy');
 s.busy=true;
 try{const x=await fn();if(current!==s)throw Error('expired');return x;}finally{s.busy=false;}
}
async function focusedAdobeInput(p){
 for(const f of p.frames()){
  if(!matchUrl(f.url(),AUTH))continue;
  try{if(await f.evaluate(()=>document.hasFocus()&&!!document.activeElement?.matches('input:not([type=file]):not([type=hidden]):not([readonly]):not([disabled]),textarea:not([readonly]):not([disabled]),[contenteditable=true]')))return true;}catch{}
 }
 return false;
}
async function payload(req){
 let n=0,parts=[];for await(const b of req){n+=b.length;if(n>2048)throw Error('body');parts.push(b);}
 const x=JSON.parse(Buffer.concat(parts).toString('utf8'));if(!x||typeof x!=='object'||Array.isArray(x))throw Error('body');return x;
}
function reply(res,status,data,type='application/json; charset=utf-8',extra={}){
 res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store, private','Pragma':'no-cache','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'",...extra});
 res.end(type.startsWith('application/json')?JSON.stringify(data):data);
}
const JS=String.raw`
const $=id=>document.getElementById(id);
let busy=false, frameSeq=0, frameReady=false, pointerStart=null;
const status=x=>$('status').textContent=x;
async function req(path,body){const r=await fetch('/web-login/'+path,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',headers:body===undefined?{}:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok){const info=await r.json().catch(()=>({}));throw Error(info.error==='memory_guard'?'Сервер остановил браузер из-за нехватки памяти.':info.error==='browser_closed'?'Браузер завершил работу.':r.status===401?'Ссылка уже использована или сервер перезапущен.':r.status===409?'Браузер занят. Нажмите Обновить.':'Не удалось выполнить действие. Нажмите Обновить.');}return r;}
async function frame(){frameReady=false;$('send').disabled=true;const r=await req('frame-info');const info=await r.json();if(info.starting){status('Браузер запускается...');await new Promise(r=>setTimeout(r,1500));return frame();}if(info.finished){finished(info);return;}$('host').textContent=info.host||'Adobe';const im=$('screen');await new Promise((resolve,reject)=>{im.onload=resolve;im.onerror=()=>reject(Error('Не удалось загрузить изображение браузера.'));im.src='/web-login/frame?v='+Date.now()+'-'+(++frameSeq);});let blank=true;try{const c=document.createElement('canvas');c.width=32;c.height=24;const ctx=c.getContext('2d',{willReadFrequently:true});ctx.drawImage(im,0,0,32,24);const data=ctx.getImageData(0,0,32,24).data;let nonwhite=0;for(let i=0;i<data.length;i+=4)if(Math.min(data[i],data[i+1],data[i+2])<245)nonwhite++;blank=nonwhite<4;}catch{blank=!info.visible_ui;}frameReady=!blank&&info.visible_ui;$('send').disabled=!frameReady;status(frameReady?'Окно готово. Нажмите на нужное поле в изображении.':'Adobe пока показывает пустую страницу. Не вводите данные. Нажмите «Обновить» или «Перезагрузить Adobe».');}
async function run(fn){if(busy)return;busy=true;status('Выполняется...');try{await fn();}catch(e){status(e.message);}finally{busy=false;}}
async function action(a){await req('action',a);await frame();}
function point(e){const r=$('screen').getBoundingClientRect();return {x:Math.min(299,Math.max(0,Math.floor((e.clientX-r.left)*300/r.width))),y:Math.min(299,Math.max(0,Math.floor((e.clientY-r.top)*300/r.height)))};}
$('screen').addEventListener('pointerdown',e=>{pointerStart={...point(e),id:e.pointerId};e.currentTarget.setPointerCapture(e.pointerId);});
$('screen').addEventListener('pointercancel',()=>{pointerStart=null;});
$('screen').addEventListener('pointerup',e=>{const a=pointerStart;pointerStart=null;if(!a||a.id!==e.pointerId)return;const b=point(e),dy=a.y-b.y;if(Math.abs(dy)>12){run(()=>action({kind:'scroll',dy:Math.max(-150,Math.min(150,Math.round(dy))),x:a.x,y:a.y}));}else run(()=>action({kind:'click',...b}));});
$('send').onclick=()=>{if(!frameReady)return;const value=$('input').value;$('input').value='';if(value)run(()=>action({kind:'text',value}));};
document.querySelectorAll('[data-key]').forEach(b=>b.onclick=()=>run(()=>action({kind:'key',key:b.dataset.key})));
document.querySelectorAll('[data-scroll]').forEach(b=>b.onclick=()=>run(()=>action({kind:'scroll',dy:Number(b.dataset.scroll)})));
$('refresh').onclick=()=>run(frame);
$('email').onclick=()=>run(async()=>{await req('email-entry',{});await frame();});
$('reload').onclick=()=>run(async()=>{await req('reload',{});await frame();});
function finished(info){$('screen').removeAttribute('src');$('controls').hidden=true;status(info.backup_ready?'Вход сохранен в зашифрованной копии. Вернитесь в ChatGPT.':'Вход передан. Резервная копия пока не подтверждена. Вернитесь в ChatGPT.');}
$('done').onclick=()=>run(async()=>{const info=await (await req('finish',{})).json();finished(info);});
$('auto').onclick=()=>run(async()=>{await req('auto-save',{enabled:true});$('auto').disabled=true;status('Автосохранение включено. Если каталог распознан, окно сохранится сразу после входа. Иначе нажмите «Вход выполнен».');});
$('close').onclick=()=>run(async()=>{await req('close',{});$('screen').removeAttribute('src');$('controls').hidden=true;status('Сессия полностью закрыта.');});
run(async()=>{const ticket=location.hash.slice(1);history.replaceState(null,'','/web-login');if(ticket)await req('redeem',{ticket});await frame();});
`;
const PAGE='<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Duty Journey — приватное окно Adobe</title><style>body{font:16px system-ui;margin:16px auto;max-width:1024px;padding:0 12px;color:#222}h1{font-size:21px}p{line-height:1.45}img{display:block;width:100%;height:auto;aspect-ratio:1/1;background:#eee;border:1px solid #bbb;touch-action:none;user-select:none;-webkit-user-drag:none}button,input{font:inherit;padding:12px;margin:4px 2px;border-radius:8px;border:1px solid #999}input{width:min(85%,360px)}.row{display:flex;flex-wrap:wrap;align-items:center}#status{min-height:44px}#host{font-weight:bold;overflow-wrap:anywhere}</style><h1>Duty Journey: удаленное окно Adobe</h1><p>Это приватное окно вашего Chromium на Render, не сайт Adobe на вашем iPhone. Ввод передается по HTTPS через ваш сервер в удаленную страницу Adobe. Не вводите данные, если адрес окна не относится к Adobe. Предпочтителен вход без пароля, если доступен. Пароль не записывается приложением в файл или журнал. По нажатию «Вход выполнен» создается зашифрованная резервная копия авторизации.</p><p>Адрес удаленной страницы: <span id="host">—</span></p><p id="status" role="status">Подключение...</p><div id="controls"><div class="row"><button id="done">Вход выполнен — сохранить</button><button id="auto">Автосохранение после входа</button></div><img id="screen" alt="Удаленное окно Adobe"><p>Нажмите поле в изображении, затем введите текст здесь и нажмите «Ввести».</p><div class="row"><input id="input" type="password" maxlength="256" autocomplete="off" autocapitalize="none" spellcheck="false" aria-label="Текст для выбранного поля Adobe"><button id="send">Ввести</button></div><div class="row"><button data-key="Enter">Enter</button><button data-key="Tab">Tab</button><button data-key="Backspace">Стереть символ</button><button data-scroll="-75">Вверх</button><button data-scroll="75">Вниз</button><button id="email">Вход через email</button><button id="refresh">Обновить</button><button id="reload">Перезагрузить Adobe</button></div><p>Прокручивайте изображение свайпом или кнопками по 75 пикселей. После входа сразу нажмите верхнюю кнопку «Вход выполнен — сохранить», не ожидая миниатюр. Автосохранение работает только если распознан ваш каталог.</p><div class="row"><button id="close">Закрыть сессию</button></div></div><script>'+JS+'</script></html>';
const csp="default-src 'none'; script-src 'sha256-"+createHash('sha256').update(JS).digest('base64')+"'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
export async function webLoginRoute(req,res,u){
 if(u.pathname!=='/web-login'&&!u.pathname.startsWith('/web-login/'))return false;
 const s=alive(),p=u.pathname;
 try{
  if(p==='/web-login'&&req.method==='GET'){reply(res,200,PAGE,'text/html; charset=utf-8',{'Content-Security-Policy':csp});return true;}
  if(req.method==='POST'&&(req.headers.origin!==origin()||!String(req.headers['content-type']||'').startsWith('application/json'))){reply(res,403,{error:'Origin forbidden'});return true;}
  if(p==='/web-login/redeem'&&req.method==='POST'){
   const a=await payload(req);
   if(!s||s.phase!=='pending'||typeof a.ticket!=='string'||!eq(hash(a.ticket),s.ticket)){reply(res,401,{error:'Expired link'});return true;}
   s.ticket=null;s.phase='starting';s.expires=Date.now()+3600000;
   const secret=rand();s.cookie=hash(secret);
      void launch(s).catch(()=>{if(current===s)void end(s,'launch_failed');});
   reply(res,200,{ok:true,starting:true},'application/json; charset=utf-8',{'Set-Cookie':COOKIE+'='+secret+'; Max-Age=3600'+attrs});return true;
  }
  const cookie=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1);
  if(cookie&&lastFailure&&Date.now()<lastFailure.expires&&eq(hash(cookie),lastFailure.cookie)){reply(res,503,{error:lastFailure.reason==='memory_guard'?'memory_guard':'browser_closed'});return true;}
  if(s?.phase==='starting'&&p==='/web-login/frame-info'&&req.method==='GET'&&cookie&&eq(hash(cookie),s.cookie)){reply(res,200,{starting:true});return true;}
  if(s?.phase==='handed_off'&&p==='/web-login/frame-info'&&req.method==='GET'&&cookie&&eq(hash(cookie),s.finishedCookie)){reply(res,200,{finished:true,backup_ready:checkpointStatus(s.owner).backup_available});return true;}
  if(!s||s.phase!=='active'||!cookie||!eq(hash(cookie),s.cookie)){reply(res,401,{error:'Unauthorized'});return true;}
  if(s.busy){reply(res,409,{error:'Busy'});return true;}
  if(p==='/web-login/frame-info'&&req.method==='GET'){
   const f=await withBusy(s,async()=>{const page=pageFor(s);const v=await page.evaluate(()=>({visible_ui:!!document.body&&(document.body.innerText.trim().length>20||Array.from(document.querySelectorAll('input,button,canvas')).some(e=>e.getBoundingClientRect().width>0&&e.getBoundingClientRect().height>0))}));return {host:new URL(page.url()).hostname,...v};});
   reply(res,200,f);return true;
  }
  if(p==='/web-login/email-entry'&&req.method==='POST'){
   await payload(req);const clicked=await withBusy(s,()=>emailEntry(s,6000));console.log('WEB_EMAIL_ENTRY '+JSON.stringify({clicked,manual:true}));if(!clicked){reply(res,409,{error:'Email entry control not found'});return true;}reply(res,200,{ok:true});return true;
  }
  if(p==='/web-login/reload'&&req.method==='POST'){
   await payload(req);await withBusy(s,async()=>{const page=pageFor(s);await page.reload({waitUntil:'domcontentloaded',timeout:18000});});reply(res,200,{ok:true});return true;
  }
  if(p==='/web-login/frame'&&req.method==='GET'){
   const f=await withBusy(s,async()=>{const page=pageFor(s);const b=await page.screenshot({type:'jpeg',quality:35,scale:'css',timeout:20000});return {b,host:new URL(page.url()).hostname};});
   reply(res,200,f.b,'image/jpeg',{'X-Remote-Host':f.host});return true;
  }
  if(p==='/web-login/action'&&req.method==='POST'){
   const a=await payload(req);
   await withBusy(s,async()=>{const page=pageFor(s);
    if(a.kind==='click'&&Number.isInteger(a.x)&&Number.isInteger(a.y)&&a.x>=0&&a.x<W&&a.y>=0&&a.y<H)await page.mouse.click(a.x,a.y);
    else if(a.kind==='text'&&typeof a.value==='string'&&a.value.length<=256&&await focusedAdobeInput(page)){try{await page.keyboard.insertText(a.value);}finally{a.value='';}}
    else if(a.kind==='key'&&['Enter','Tab','Backspace'].includes(a.key))await page.keyboard.press(a.key);
    else if(a.kind==='scroll'&&Number.isInteger(a.dy)&&Math.abs(a.dy)<=150&&a.dy!==0){await page.mouse.move(Number.isInteger(a.x)&&a.x>=0&&a.x<W?a.x:Math.floor(W/2),Number.isInteger(a.y)&&a.y>=0&&a.y<H?a.y:Math.floor(H/2));await page.mouse.wheel(0,a.dy);await new Promise(r=>setTimeout(r,140));}
    else throw Error('Invalid action');
   });reply(res,200,{ok:true});return true;
  }
  if(p==='/web-login/auto-save'&&req.method==='POST'){
   const a=await payload(req);if(a.enabled!==true){reply(res,400,{error:'Explicit opt-in required'});return true;}s.autoSave=true;reply(res,200,{ok:true});return true;
  }
  if(p==='/web-login/finish'&&req.method==='POST'){
   await payload(req);
   if(!await confirmedCatalogPage(s,false)){reply(res,409,{error:'Finish signing in first'});return true;}
   const result=await withBusy(s,()=>finishHandoff(s));
   reply(res,result.ok?200:503,result,'application/json; charset=utf-8',{'Set-Cookie':clear});return true;
  }
  if(p==='/web-login/close'&&req.method==='POST'){await payload(req);await end(s);reply(res,200,{ok:true},'application/json; charset=utf-8',{'Set-Cookie':clear});return true;}
  reply(res,404,{error:'Not found'});return true;
 }catch(e){if(p==='/web-login/frame')console.log('WEB_FRAME_FAILURE '+JSON.stringify({kind:/timeout/i.test(String(e?.message))?'timeout':'unavailable',phase:s?.phase??'none'}));reply(res,502,{error:'Remote browser unavailable or action rejected'});return true;}
}
