// Opaque authenticated OAuth tokens; only this service can decrypt them.
import {randomBytes,hkdfSync,createCipheriv,createDecipheriv} from 'node:crypto';
const MAX=32768;
function key(kind){
 if(!['access','refresh'].includes(kind))throw Error('Invalid token kind');
 const a=process.env.MCP_CLIENT_SECRET,b=process.env.ADOBE_CLIENT_SECRET;
 if(!a||!b)throw Error('Missing token key material');
 return Buffer.from(hkdfSync('sha256',Buffer.from(a+'\0'+b),Buffer.from('djlr-oauth-envelope-v1'),Buffer.from('oauth-'+kind),32));
}
function aad(kind,resource){return Buffer.from('DJLR_OAUTH_V1\0'+kind+'\0'+resource);}
export function sealOAuth(kind,resource,data){
 const raw=Buffer.from(JSON.stringify(data));if(raw.length>MAX)throw Error('Token too large');
 const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key(kind),iv);c.setAAD(aad(kind,resource));
 const b=Buffer.concat([iv,c.update(raw),c.final(),c.getAuthTag()]);
 return 'djlr1.'+b.toString('base64url');
}
export function openOAuth(kind,resource,value){
 try{
  if(typeof value!=='string'||value.length>MAX*2||!/^djlr1\.[A-Za-z0-9_-]+$/.test(value))return null;
  const b=Buffer.from(value.slice(6),'base64url');if(b.length<29)return null;
  const d=createDecipheriv('aes-256-gcm',key(kind),b.subarray(0,12));
  d.setAAD(aad(kind,resource));d.setAuthTag(b.subarray(-16));
  const raw=Buffer.concat([d.update(b.subarray(12,-16)),d.final()]);
  if(raw.length>MAX)return null;
  const x=JSON.parse(raw.toString('utf8'));
  if(x.v!==1||x.kind!==kind||x.resource!==resource||!Number.isFinite(x.exp)||x.exp<=Date.now())return null;
  return x;
 }catch{return null;}
}
