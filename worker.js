const dec=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));
export default {async fetch(req,env){
const deny=()=>new Response('Access denied',{status:403,headers:{'Cache-Control':'no-store'}});
try{
if(!env.ACCESS_TEAM_DOMAIN||!env.ACCESS_AUD)return deny();
const token=req.headers.get('Cf-Access-Jwt-Assertion');if(!token)return deny();
const [h,p,s]=token.split('.');const header=JSON.parse(new TextDecoder().decode(dec(h))),payload=JSON.parse(new TextDecoder().decode(dec(p)));
const issuer='https://'+env.ACCESS_TEAM_DOMAIN;
if(header.alg!=='RS256'||payload.iss!==issuer||!Array.isArray(payload.aud)||!payload.aud.includes(env.ACCESS_AUD)||!payload.email||!Number.isFinite(payload.exp)||payload.exp<=Date.now()/1000)return deny();
const res=await fetch(issuer+'/cdn-cgi/access/certs');if(!res.ok)return deny();
const keys=await res.json();const jwk=keys.keys.find(k=>k.kid===header.kid);if(!jwk)return deny();
const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,dec(s),new TextEncoder().encode(h+'.'+p)))return deny();
const asset=await env.ASSETS.fetch(req);const out=new Response(asset.body,asset);out.headers.set('Cache-Control','private, no-store');return out;
}catch{return deny();}
}};