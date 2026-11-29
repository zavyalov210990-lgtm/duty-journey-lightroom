// Encrypted, catalog-bound Playwright session checkpoint. Never expose plaintext state.
import {randomBytes,hkdfSync,createCipheriv,createDecipheriv} from 'node:crypto';
import {gzipSync,gunzipSync} from 'node:zlib';
const MAX_AGE=30*24*60*60*1000, MAX_RAW=262144, MAX_SEALED=32768;
const ENV='LIGHTROOM_WEB_SESSION_SEALED_V1';
let volatile=null;
const domains=['adobe.com','adobelogin.com'];
function allowedDomain(value){
 const h=String(value||'').replace(/^\./,'').toLowerCase();
 return domains.some(d=>h===d||h.endsWith('.'+d));
}
function safeOrigin(value){
 try{const u=new URL(value);return u.protocol==='https:'&&u.origin===value&&!u.username&&!u.password&&(!u.port||u.port==='443')&&allowedDomain(u.hostname);}catch{return false;}
}
function safeUrl(value){
 try{const u=new URL(value);return u.origin==='https://lightroom.adobe.com'&&!u.username&&!u.password&&value.length<=2048;}catch{return false;}
}
function key(){
 const a=process.env.MCP_CLIENT_SECRET,b=process.env.ADOBE_CLIENT_SECRET;
 if(!a||!b)throw Error('Missing backup key material');
 return Buffer.from(hkdfSync('sha256',Buffer.from(a+'\0'+b),Buffer.from('duty-journey-lightroom-backup-salt-v1'),Buffer.from('render-web-session-aes-256-gcm-v1'),32));
}
function aad(owner){if(typeof owner!=='string'||!/^[A-Za-z0-9_-]{1,80}$/.test(owner))throw Error('Invalid catalog');return Buffer.from('DJLR_WEB_V1\0'+new URL(process.env.RENDER_EXTERNAL_URL).origin+'\0'+owner);}
function seal(owner,data){
 const raw=Buffer.from(JSON.stringify(data));if(raw.length>MAX_RAW)throw Error('Checkpoint too large');
 const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key(),iv);
 c.setAAD(aad(owner));const packed=Buffer.concat([c.update(gzipSync(raw)),c.final()]);
 const encoded='v1.'+Buffer.concat([iv,c.getAuthTag(),packed]).toString('base64url');
 if(encoded.length>MAX_SEALED)throw Error('Checkpoint too large');
 return encoded;
}
function unseal(owner,encoded){
 if(typeof encoded!=='string'||encoded.length>MAX_SEALED||!/^v1\.[A-Za-z0-9_-]+$/.test(encoded))throw Error('Invalid checkpoint');
 const b=Buffer.from(encoded.slice(3),'base64url');if(b.length<29)throw Error('Invalid checkpoint');
 const d=createDecipheriv('aes-256-gcm',key(),b.subarray(0,12));
 d.setAAD(aad(owner));d.setAuthTag(b.subarray(12,28));
 const packed=Buffer.concat([d.update(b.subarray(28)),d.final()]);
 const data=JSON.parse(gunzipSync(packed,{maxOutputLength:MAX_RAW}).toString('utf8'));
 if(data.v!==1||!Number.isFinite(data.created)||!Number.isFinite(data.expires)||data.expires<=Date.now()||data.created>Date.now()+60000||data.expires-data.created>MAX_AGE||!safeUrl(data.url)||!Array.isArray(data.state?.cookies)||!Array.isArray(data.state?.origins))throw Error('Expired or invalid checkpoint');
 if(data.state.cookies.some(c=>!allowedDomain(c.domain))||data.state.origins.some(o=>!safeOrigin(o.origin)))throw Error('Unexpected origin');
 return data;
}
export async function makeCheckpoint(owner,context,url){
 if(!safeUrl(url))throw Error('Unexpected Lightroom URL');
 const raw=await context.storageState(); // no IndexedDB or screenshots; no file output
 const cookies=raw.cookies.filter(c=>allowedDomain(c.domain)&&(c.expires===-1||c.expires>Date.now()/1000));
 if(!cookies.length)throw Error('No Adobe cookies available');
 const origins=raw.origins.filter(o=>safeOrigin(o.origin)).map(o=>({origin:o.origin,localStorage:(o.localStorage||[]).filter(x=>typeof x.name==='string'&&typeof x.value==='string'&&!/password|passwd|passphrase|otp|one.?time.?code/i.test(x.name))}));
 const created=Date.now(),expires=created+MAX_AGE;
 let mode='cookies_and_local_storage',data={v:1,created,expires,url,state:{cookies,origins},mode},blob;
 try{blob=seal(owner,data);}catch{mode='cookies_only';data={...data,mode,state:{cookies,origins:[]}};blob=seal(owner,data);}
 // Verify authenticated encryption roundtrip before accepting the snapshot.
 unseal(owner,blob);
 volatile={owner,blob,created,expires,mode};
 return {ready:true,mode,expires_at:new Date(expires).toISOString()};
}
export function lookupCheckpoint(owner){
 const candidate=volatile?.owner===owner&&volatile.expires>Date.now()?volatile.blob:process.env[ENV];
 try{const data=unseal(owner,candidate);return {blob:candidate,created:data.created,expires:data.expires,mode:data.mode,persistent:candidate===process.env[ENV]};}catch{return null;}
}
export function restoreCheckpoint(owner,blob){return unseal(owner,blob);}
export function checkpointStatus(owner){
 const p=lookupCheckpoint(owner);
 return {backup_available:!!p,backup_persistent:!!p?.persistent,backup_expires_at:p?new Date(p.expires).toISOString():null,backup_mode:p?.mode??null};
}
export function checkpointForRender(owner){
 const p=lookupCheckpoint(owner);
 if(!p)return {ready:false,reason:'No valid user-approved checkpoint'};
 return {ready:true,already_persistent:p.persistent,environment_key:ENV,encrypted_checkpoint:p.blob,expires_at:new Date(p.expires).toISOString(),mode:p.mode};
}
export function clearVolatileCheckpoint(owner){if(volatile?.owner===owner)volatile=null;}
