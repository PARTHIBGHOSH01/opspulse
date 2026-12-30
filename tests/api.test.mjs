import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
test('account isolation, heartbeat, automatic incident, investigation and export',async()=>{
 const dir=mkdtempSync(path.join(tmpdir(),'opspulse-'));process.env.DATABASE_PATH=path.join(dir,'test.db');
 const {server}=await import('../server.mjs');await new Promise(r=>server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+server.address().port;
 let cookie='';
 const call=async(p,method='GET',data,custom={})=>fetch(base+'/api'+p,{method,headers:{'Content-Type':'application/json',Cookie:cookie,...custom},body:data===undefined?undefined:JSON.stringify(data)});
 try{
 assert.equal((await call('/workspace')).status,401);
 const reg=await call('/register','POST',{email:'one@example.test',name:'Analyst',password:'longpassword123'});assert.equal(reg.status,200);cookie=reg.headers.get('set-cookie').split(';')[0];
 let w=await (await call('/workspace')).json();assert.equal(w.services.length,6);assert.equal(w.incidents.length,3);
 const add=await (await call('/services','POST',{name:'New API',category:'Backend'})).json();assert.equal(add.token.length,64);
 assert.equal((await call('/heartbeat','POST',{status:'Offline',latency:0},{Authorization:'Bearer '+add.token})).status,200);
 await call('/heartbeat','POST',{status:'Offline',latency:0},{Authorization:'Bearer '+add.token});
 w=await (await call('/workspace')).json();let i=w.incidents.filter(r=>r.service_id===add.id);assert.equal(i.length,1);assert.equal(i[0].priority,'P1');
 assert.equal((await call('/incidents/'+i[0].id,'PATCH',{status:'Resolved',cause:''})).status,400);
 assert.equal((await call('/incidents/'+i[0].id,'PATCH',{status:'Resolved',assignee:'Analyst',cause:'Restarted service'})).status,200);
 assert.match(await (await call('/export')).text(),/Restarted service/);
 let reg2=await call('/register','POST',{email:'two@example.test',name:'Other',password:'longpassword123'});cookie=reg2.headers.get('set-cookie').split(';')[0];assert.equal((await call('/incidents/'+i[0].id,'PATCH',{status:'Open'})).status,404);
 assert.equal((await call('/logout','POST')).status,200);assert.equal((await call('/workspace')).status,401);
 }finally{await new Promise(r=>server.close(r));rmSync(dir,{recursive:true,force:true})}
});
