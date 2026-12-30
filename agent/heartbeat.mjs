// Run only against a health endpoint you own or are authorized to monitor.
// Set OPS_URL, OPS_TOKEN, HEALTH_URL environment variables.
const {OPS_URL,OPS_TOKEN,HEALTH_URL}=process.env;
if(!OPS_URL||!OPS_TOKEN||!HEALTH_URL){console.error('Set OPS_URL, OPS_TOKEN and HEALTH_URL');process.exit(1)}
let busy=false;
async function tick(){
 if(busy)return;busy=true;
 let start=performance.now(),status='Offline',latency=0;
 try{let r=await fetch(HEALTH_URL,{signal:AbortSignal.timeout(10000),redirect:'error'});latency=Math.round(performance.now()-start);status=r.ok?(latency>1000?'Degraded':'Operational'):'Offline'}
 catch{latency=Math.round(performance.now()-start)}
 try{let r=await fetch(new URL('/api/heartbeat',OPS_URL),{method:'POST',headers:{Authorization:'Bearer '+OPS_TOKEN,'Content-Type':'application/json'},body:JSON.stringify({status,latency}),signal:AbortSignal.timeout(10000),redirect:'error'});console.log(new Date().toISOString(),status,latency+' ms',r.ok?'sent':'rejected '+r.status)}
 catch(e){console.error('Heartbeat delivery failed:',e.message)}
 finally{busy=false}
}
await tick();setInterval(tick,60000);
