import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, createHash, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
const root=path.dirname(fileURLToPath(import.meta.url));
const db=new DatabaseSync(process.env.DATABASE_PATH||path.join(root,'opspulse.db'));
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,name TEXT,salt TEXT,hash TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER,expires INTEGER);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY,uid INTEGER,name TEXT,category TEXT,token TEXT,status TEXT,last_seen INTEGER,latency INTEGER,demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,uid INTEGER,service_id INTEGER,title TEXT,priority TEXT,status TEXT,assignee TEXT,cause TEXT,created INTEGER,due INTEGER,resolved INTEGER,automatic INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,uid INTEGER,incident_id INTEGER,ts INTEGER,note TEXT);`);
const now=()=>Date.now(), hash=s=>createHash('sha256').update(s).digest('hex'), token=()=>randomBytes(32).toString('hex');
const severity={P1:60,P2:240,P3:1440,P4:4320};
const send=(res,code,data,headers={})=>{res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...headers});res.end(JSON.stringify(data))};
function fail(code,message){throw Object.assign(new Error(message),{status:code})}
function valid(v,max=120){if(typeof v!=='string'||!v.trim()||v.length>max)fail(400,'Enter a valid value');return v.trim()}
async function body(req){let size=0, chunks=[];for await(const c of req){size+=c.length;if(size>65536)fail(413,'Request too large');chunks.push(c)}try{return JSON.parse(Buffer.concat(chunks).toString()||'{}')}catch{fail(400,'Invalid JSON')}}
function session(req){let t=(req.headers.cookie||'').match(/(?:^|;\s*)ops_session=([a-f0-9]+)/)?.[1];return t?db.prepare('SELECT users.id,name,email FROM sessions JOIN users ON uid=users.id WHERE token=? AND expires>?').get(hash(t),now()):null}
function log(uid,incident,note){db.prepare('INSERT INTO events(uid,incident_id,ts,note) VALUES(?,?,?,?)').run(uid,incident,now(),note)}
function incident(uid,sid,title,priority,automatic=0,created=now()){
 const id=Number(db.prepare('INSERT INTO incidents(uid,service_id,title,priority,status,assignee,cause,created,due,automatic) VALUES(?,?,?,?,?,?,?,?,?,?)').run(uid,sid,title,priority,'Open','','',created,created+severity[priority]*60000,automatic).lastInsertRowid);log(uid,id,'Incident opened: '+title);return id
}
function seed(uid){
 const data=[['Identity gateway','Authentication','Operational',82],['Payments API','Backend','Degraded',780],['Customer portal','Frontend','Operational',143],['Analytics pipeline','Data','Operational',218],['Notification worker','Messaging','Offline',0],['Inventory sync','Integration','Operational',110]];
 let ids=[];for(const [name,cat,status,lat] of data)ids.push(Number(db.prepare('INSERT INTO services(uid,name,category,token,status,last_seen,latency,demo) VALUES(?,?,?,?,?,?,?,1)').run(uid,name,cat,hash(token()),status,now(),lat).lastInsertRowid));
 incident(uid,ids[1],'Elevated payment API latency','P2',0,now()-57*60000);incident(uid,ids[4],'Notification worker unavailable','P1',0,now()-78*60000);
 let id=incident(uid,ids[3],'Delayed nightly data refresh','P3',0,now()-6*3600000);
 db.prepare('UPDATE incidents SET status=?,assignee=?,cause=?,resolved=? WHERE id=?').run('Resolved','Demo analyst','Source queue backlog cleared',now()-4*3600000,id);log(uid,id,'Demo incident resolved');
}
function refresh(uid){
 // Only live services (not synthetic examples) are checked for stale heartbeats.
 const rows=db.prepare("SELECT id,name FROM services WHERE uid=? AND demo=0 AND status NOT IN ('Offline','Awaiting heartbeat') AND last_seen<?").all(uid,now()-180000);
 for(const r of rows){db.prepare("UPDATE services SET status='Offline' WHERE id=?").run(r.id);if(!db.prepare("SELECT id FROM incidents WHERE service_id=? AND automatic=1 AND status!='Resolved'").get(r.id))incident(uid,r.id,r.name+' heartbeat expired','P1',1)}
}
function authCookie(t,req){return 'ops_session='+t+'; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800'+(process.env.SECURE_COOKIES==='1'||req.socket.encrypted?'; Secure':'')}
const attempts=new Map();
export const server=http.createServer(async(req,res)=>{
 try{
 const u=new URL(req.url,'http://localhost'),p=u.pathname,m=req.method;
 if(p==='/'||p==='/app.js'||p==='/style.css'){
   if(m!=='GET')return send(res,405,{error:'Method not allowed'});
   const name=p==='/'?'index.html':p.slice(1);res.writeHead(200,{'Content-Type':name.endsWith('.html')?'text/html; charset=utf-8':name.endsWith('.js')?'text/javascript; charset=utf-8':'text/css; charset=utf-8','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});return res.end(readFileSync(path.join(root,'public',name)))
 }
 if(p==='/api/health')return send(res,200,{status:'ok'});
 if(p==='/api/register'||p==='/api/login'){
   if(m!=='POST')fail(405,'Method not allowed');const d=await body(req),email=valid(d.email,150).toLowerCase(),password=valid(d.password,200);if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))fail(400,'Invalid email');
   const address=req.socket.remoteAddress||'local',a=attempts.get(address)||{n:0,t:now()};if(now()-a.t>600000){a.n=0;a.t=now()}if(++a.n>35)fail(429,'Too many attempts, try later');attempts.set(address,a);
   let record=db.prepare('SELECT * FROM users WHERE email=?').get(email),id;
   if(p==='/api/register'){
    if(password.length<10)fail(400,'Password must contain at least 10 characters');if(record)fail(409,'Email already registered');const salt=randomBytes(16).toString('hex'),name=valid(d.name,80);
    id=Number(db.prepare('INSERT INTO users(email,name,salt,hash) VALUES(?,?,?,?)').run(email,name,salt,scryptSync(password,salt,64).toString('hex')).lastInsertRowid);seed(id)
   }else{if(!record||!timingSafeEqual(scryptSync(password,record.salt,64),Buffer.from(record.hash,'hex')))fail(401,'Invalid email or password');id=record.id}
   const t=token();db.prepare('DELETE FROM sessions WHERE expires<?').run(now());db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(t),id,now()+604800000);return send(res,200,{ok:true},{'Set-Cookie':authCookie(t,req)});
 }
 if(p==='/api/heartbeat'&&m==='POST'){
    const key=req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];if(!key)fail(401,'Missing service token');const service=db.prepare('SELECT * FROM services WHERE token=? AND demo=0').get(hash(key));if(!service)fail(401,'Invalid service token');const d=await body(req);if(!['Operational','Degraded','Offline'].includes(d.status)||!Number.isFinite(d.latency)||d.latency<0||d.latency>600000)fail(400,'Invalid heartbeat');
    db.prepare('UPDATE services SET status=?,last_seen=?,latency=? WHERE id=?').run(d.status,now(),Math.round(d.latency),service.id);
    if(d.status!=='Operational'&&!db.prepare("SELECT id FROM incidents WHERE service_id=? AND automatic=1 AND status!='Resolved'").get(service.id))incident(service.uid,service.id,service.name+' reports '+d.status.toLowerCase(),d.status==='Offline'?'P1':'P2',1);
    if(d.status==='Operational'&&service.status!=='Operational')log(service.uid,null,service.name+' recovered; review related incidents');
    return send(res,200,{ok:true})
 }
 const user=session(req);if(!user)fail(401,'Sign in required');const uid=user.id;
 if(p==='/api/logout'&&m==='POST'){const t=(req.headers.cookie||'').match(/ops_session=([a-f0-9]+)/)?.[1];if(t)db.prepare('DELETE FROM sessions WHERE token=?').run(hash(t));return send(res,200,{ok:true},{'Set-Cookie':'ops_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'})}
 if(p==='/api/workspace'&&m==='GET'){
    refresh(uid);return send(res,200,{user,services:db.prepare('SELECT id,name,category,status,last_seen,latency,demo FROM services WHERE uid=? ORDER BY id').all(uid),incidents:db.prepare('SELECT incidents.*,services.name AS service FROM incidents JOIN services ON service_id=services.id WHERE incidents.uid=? ORDER BY incidents.created DESC').all(uid),events:db.prepare('SELECT incident_id,ts,note FROM events WHERE uid=? ORDER BY id DESC LIMIT 100').all(uid)})
 }
 if(p==='/api/services'&&m==='POST'){
   const d=await body(req),name=valid(d.name,80),category=valid(d.category,60),key=token();let id=Number(db.prepare("INSERT INTO services(uid,name,category,token,status,last_seen,latency,demo) VALUES(?,?,?,?,?,0,0,0)").run(uid,name,category,hash(key),'Awaiting heartbeat').lastInsertRowid);log(uid,null,'Service registered: '+name);return send(res,201,{id,token:key})
 }
 if(p==='/api/incidents'&&m==='POST'){
   const d=await body(req),sid=Number(d.service_id),title=valid(d.title,150);if(!Object.hasOwn(severity,d.priority)||!db.prepare('SELECT id FROM services WHERE uid=? AND id=?').get(uid,sid))fail(400,'Invalid service or priority');return send(res,201,{id:incident(uid,sid,title,d.priority)})
 }
 const match=p.match(/^\/api\/incidents\/(\d+)$/);
 if(match&&m==='PATCH'){
   const id=Number(match[1]),r=db.prepare('SELECT * FROM incidents WHERE uid=? AND id=?').get(uid,id);if(!r)fail(404,'Incident not found');const d=await body(req),status=d.status,assignee=String(d.assignee||'').trim(),cause=String(d.cause||'').trim(),note=String(d.note||'').trim();
   if(!['Open','Investigating','Mitigated','Resolved'].includes(status)||assignee.length>80||cause.length>1500||note.length>1000)fail(400,'Invalid update');if(status==='Resolved'&&!cause)fail(400,'Document the root cause or resolution before closing');
   db.prepare('UPDATE incidents SET status=?,assignee=?,cause=?,resolved=? WHERE uid=? AND id=?').run(status,assignee,cause,status==='Resolved'?(r.resolved||now()):null,uid,id);log(uid,id,'Status: '+status+(assignee?' · '+assignee:'')+(note?' · '+note:''));return send(res,200,{ok:true})
 }
 if(p==='/api/export'&&m==='GET'){
   const rows=db.prepare('SELECT incidents.*,services.name AS service FROM incidents JOIN services ON service_id=services.id WHERE incidents.uid=?').all(uid);
   const cell=v=>'"'+String(v??'').replace(/^[=+@\-\t\r]/,"'$&").replaceAll('"','""')+'"';
   const cols=['id','service','title','priority','status','assignee','cause','created','due','resolved'];res.writeHead(200,{'Content-Type':'text/csv','Content-Disposition':'attachment; filename=opspulse-incidents.csv','Cache-Control':'no-store'});return res.end([cols.join(','),...rows.map(r=>cols.map(k=>cell(r[k])).join(','))].join('\n'))
 }
 fail(404,'Not found');
 }catch(e){if(!res.headersSent)send(res,e.status||500,{error:e.status?e.message:'Internal error'});else res.end();if(!e.status)console.error(e)}
});
if(process.argv[1]===fileURLToPath(import.meta.url))server.listen(Number(process.env.PORT||8000),'0.0.0.0',()=>console.log('OpsPulse listening'));
