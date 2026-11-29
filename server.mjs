import {secureRoute} from './secure-mcp.mjs';
import http from 'node:http';
import {randomBytes,timingSafeEqual} from 'node:crypto';
const env=process.env;
const ims='https://ims-na1.adobelogin.com';
const scopes='openid,AdobeID,lr_partner_apis,lr_partner_rendition_apis';
function equal(a,b){if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&x.length>0&&timingSafeEqual(x,y);}
function respond(res,status,body,type='text/plain; charset=utf-8'){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"});res.end(body);}
function redirect(res,url,cookie){res.writeHead(303,{'Location':url,'Set-Cookie':cookie,'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});res.end();}
const cookieName='__Host-lr_state';
const cookieAttrs='; Path=/; Secure; HttpOnly; SameSite=Lax';
const clearCookie=cookieName+'=; Max-Age=0'+cookieAttrs;
function config(){if(!env.ADOBE_CLIENT_ID||!env.ADOBE_CLIENT_SECRET||!env.RENDER_EXTERNAL_URL)return null;const origin=new URL(env.RENDER_EXTERNAL_URL).origin;if(!origin.startsWith('https://'))return null;return {origin,callback:origin+'/oauth/callback'};}
async function upstream(url,options={}){return fetch(url,{...options,redirect:'error',signal:AbortSignal.timeout(15000)});}

// Public connectivity probe only. No Adobe credentials, tokens, or user data are accessed.
async function mcpProbe(req,res){
 if(req.headers.origin && req.headers.origin!=='https://chatgpt.com' && req.headers.origin!=='https://www.chatgpt.com') return respond(res,403,'Origin forbidden');
 if(req.method!=='POST'){res.setHeader('Allow','POST');return respond(res,405,'Use POST');}
 let chunks=[],size=0;
 for await(const chunk of req){size+=chunk.length;if(size>65536)return respond(res,413,'Request too large');chunks.push(chunk);}
 let m;try{m=JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{return respond(res,400,'Invalid JSON');}
 if(!m||m.jsonrpc!=='2.0'||typeof m.method!=='string')return respond(res,400,'Invalid JSON-RPC');
 if(!Object.hasOwn(m,'id')){res.writeHead(202);return res.end();}
 let result,error;
 const tool={name:'connection_check',description:'Check MCP connectivity only. Does not access Lightroom or any user data.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:false}};
 switch(m.method){
 case 'initialize':result={protocolVersion:['2024-11-05','2025-03-26','2025-06-18','2025-11-25'].includes(m.params?.protocolVersion)?m.params.protocolVersion:'2025-06-18',capabilities:{tools:{listChanged:false}},serverInfo:{name:'duty-journey-lightroom-test',version:'0.1.0'}};break;
 case 'ping':result={};break;
 case 'tools/list':result={tools:[tool]};break;
 case 'tools/call':if(m.params?.name===tool.name){result={content:[{type:'text',text:'MCP connection OK. Lightroom access is not enabled on this endpoint.'}]};}else{error={code:-32602,message:'Unknown tool'};}break;
 default:error={code:-32601,message:'Method not found'};
 }
 return respond(res,200,JSON.stringify({jsonrpc:'2.0',id:m.id,...(error?{error}:{result})}),'application/json; charset=utf-8');
}

http.createServer(async(req,res)=>{
try{
const u=new URL(req.url,'http://localhost');
if(await secureRoute(req,res,u))return;
if(u.pathname==='/mcp-test')return await mcpProbe(req,res);
if(req.method!=='GET')return respond(res,405,'GET only');
if(u.pathname==='/health')return respond(res,200,'OK');
if(u.pathname==='/')return respond(res,200,'Duty Journey Lightroom - read-only diagnostic. Open /oauth/start to authorize Adobe and check catalog access.');
const cfg=config();
if(!cfg)return respond(res,503,'Missing Adobe credentials or public Render URL.');
if(u.pathname==='/oauth/start'){
const state=randomBytes(32).toString('base64url');
const target=new URL(ims+'/ims/authorize/v2');
target.search=new URLSearchParams({client_id:env.ADOBE_CLIENT_ID,redirect_uri:cfg.callback,scope:scopes,state,response_type:'code'}).toString();
return redirect(res,target.toString(),cookieName+'='+state+'; Max-Age=600'+cookieAttrs);
}
if(u.pathname==='/oauth/callback'){
const stored=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookieName+'='))?.slice(cookieName.length+1);
res.setHeader('Set-Cookie',clearCookie);
if(!equal(stored,u.searchParams.get('state')))return respond(res,400,'OAuth state missing or invalid. Restart /oauth/start in the same browser.');
if(u.searchParams.has('error'))return respond(res,403,'Adobe declined authorization. Check beta-user access and permissions.');
const code=u.searchParams.get('code');
if(!code)return respond(res,400,'Missing authorization code.');
const basic=Buffer.from(env.ADOBE_CLIENT_ID+':'+env.ADOBE_CLIENT_SECRET).toString('base64');
const tokenRes=await upstream(ims+'/ims/token/v3',{method:'POST',headers:{Authorization:'Basic '+basic,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',code,redirect_uri:cfg.callback})});
if(!tokenRes.ok)return respond(res,502,'Adobe token exchange failed: HTTP '+tokenRes.status);
const token=await tokenRes.json();
if(typeof token.access_token!=='string')return respond(res,502,'Adobe response did not contain an access token.');
const headers={'X-API-Key':env.ADOBE_CLIENT_ID,Authorization:'Bearer '+token.access_token};
const checks=await Promise.all(['/v2/account','/v2/catalog'].map(async path=>{const r=await upstream('https://lr.adobe.io'+path,{headers});if(r.body)await r.body.cancel();return {path,http_status:r.status,ok:r.ok};}));
return respond(res,200,JSON.stringify({adobe_authorization:'ok',checks,all_ok:checks.every(c=>c.ok),notes:'Read-only test. No tokens or catalog contents retained. MCP and edit access not implemented.'},null,2),'application/json; charset=utf-8');
}
return respond(res,404,'Not found');
}catch{return respond(res,502,'Diagnostic request failed. Retry once after checking configuration.');}
}).listen(Number(env.PORT||10000),'0.0.0.0');
