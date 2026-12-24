const api='https://storage.googleapis.com/storage/v1/b/gatra-prd-c335-icw6-asia-southeast2/o/current.json?alt=media';
const $=s=>document.querySelector(s);
let token='', generation=0, metric='bots',scope='',timer, last, world;
const status=$('#status');
function clearReport(message){
 $('#country').onchange=null;

 last=null;status.textContent=message;status.style.color='#ff9165';
 $('#report').hidden=true;$('#stamp').textContent='';
 for(const s of ['#metrics','#rank','#evidence','#scope','#country','svg']) $(s).replaceChildren();
}
function logout(message=''){
 generation++;clearTimeout(timer);token='';scope='';metric='bots';
 clearReport('SIGNED OUT');$('#login').hidden=false;$('#logout').hidden=true;$('#error').textContent=message;
}
$('#logout').onclick=()=>logout();
window.addEventListener('pagehide',()=>logout());
$('#login').onsubmit=e=>{
 e.preventDefault(); const input=$('#secret').value.trim();$('#secret').value='';
 if(!input.startsWith('icw6.')||input.length<7)return logout('Use a Cyber Watch session starting with icw6.');
 token=input.slice(5);
 $('#login').hidden=true;$('#logout').hidden=false;status.textContent='CONNECTING';
 refresh(++generation);
};
async function refresh(id){
 try{
 const r=await fetch(api,{headers:{Authorization:'Bearer '+token},cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(15000)});
 if(id!==generation)return;
 if([401,403].includes(r.status))return logout('Access denied or expired. Generate a new session.');
 if(!r.ok)throw Error();
 const data=await r.json();
 data.now=Date.now();
 if(!Number.isSafeInteger(data.end)||!Number.isSafeInteger(data.latest)||data.end>data.now+120000||
    data.now-data.end>900000||data.latest>data.end||!data.countries)throw Error();
 if(id!==generation)return;
 world??=(await (await fetch('/data/countries.geojson',{signal:AbortSignal.timeout(15000)})).json()).features
.filter(f=>['Polygon','MultiPolygon'].includes(f.geometry?.type)).map(({properties:p,geometry:g})=>[
 p['ISO3166-1-Alpha-2'],p.name,(g.type==='MultiPolygon'?g.coordinates:[g.coordinates]).map(poly=>poly[0])
]);

 if(id!==generation)return;
 clearReport('LOADING');
 render(data);last={...data,start:performance.now()};age();
 $('#report').hidden=false;
 $('#stamp').textContent='Window ends '+new Date(data.end).toISOString().slice(0,19).replace('T',' ')+' UTC';
 }catch{
 if(id!==generation)return;
 clearReport('DISCONNECTED · retrying in 60s');
 }
 timer=setTimeout(()=>refresh(id),60000);
}
function age(){
 if(!last)return;
 if(performance.now()-last.start+last.now-last.end>900000){clearReport('DISCONNECTED · snapshot expired');return;}
 const secs=Math.floor((Math.max(last.now,last.end)-last.latest+performance.now()-last.start)/1000);
 status.textContent=!last.latest?'NO EVENTS':(secs>=360?'STALE':'● LIVE')+' · latest event '+secs+'s ago';
 status.style.color=last.latest&&secs<360?'#7ee4d4':'#ff9165';
}
setInterval(age,5000);
function render(data){
const fmt=n=>n.toLocaleString('en-US');
const rows=Object.entries(data.countries), names=new Map(world.map(([code,name])=>[code,name]));
const name=k=>k==='??'?'Unlocated':names.get(k)||k;
const labels={n:'Requests',blocks:'Blocked',bots:'Malicious bot',ai_n:'AI markers',art_n:'ARTEX markers',manual_n:'Human review',sweeps:'Sweep sources',browsers:'Suspect browser',headless_n:'Headless'};
const totals={};for(const [,v] of rows)for(const [k,n] of Object.entries(v)) totals[k]=(totals[k]||0)+n;

const country=$('#country');
country.add(new Option('All sources',''));
for(const [k] of rows.sort(([a],[b])=>name(a).localeCompare(name(b))))country.add(new Option(name(k),k));
country.onchange=()=>select(country.value);
function select(k){scope=k;country.value=k;draw()}
function button(el,t,on,click){
 const b=document.createElement('button');b.textContent=t;b.classList.toggle('on',on);b.onclick=click;el.append(b);return b
}
const svg=$('svg');
function shape(tag,attrs,parent){
 const node=document.createElementNS(svg.namespaceURI,tag);
 for(const [k,v] of Object.entries(attrs))node.setAttribute(k,v);
 parent.append(node);return node
}
const groups=new Map();
for(const [code,label,rings] of world){
 const g=shape('g',{},svg);
 const project=([x,y])=>[450+x*2.5,225-y*2.5];
 const r=rings.filter(a=>a.length>2).sort((a,b)=>b.length-a.length);
 if(!r.length)continue;
 shape('path',{d:r.map(a=>'M'+a.map(project).join('L')+'Z').join('')},g);
 if(!data.countries[code])continue;
 const pts=r[0].map(project),avg=i=>pts.reduce((sum,p)=>sum+p[i],0)/pts.length;
 groups.set(code,{g,x:avg(0),y:avg(1)});
 g.onclick=()=>select(scope===code?'':code)
}
function draw(){
 $('#metrics').replaceChildren();
 for(const [k,label] of Object.entries(labels)){
 const b=button($('#metrics'),label,k===metric,()=>{metric=k;draw()});
 const count=document.createElement('b');count.textContent=fmt(totals[k]||0);b.append(count)
 }
 $('#title').textContent=labels[metric]+' · source countries';
 svg.querySelectorAll('circle,title').forEach(e=>e.remove());
 const list=$('#rank');list.replaceChildren();
 for(const [k,v] of rows.sort((a,b)=>b[1][metric]-a[1][metric])){
 const n=v[metric],point=groups.get(k),label=name(k)+' · '+fmt(n);
 if(point){
 const {g,x,y}=point;g.setAttribute('class',scope===k?'active selected':'active');
 shape('title',{},g).textContent=label;
 if(n){const marker=shape('circle',{cx:x,cy:y,r:3+Math.log10(n+1)*2,style:scope===k?'fill:#45efd2':''},svg);
 marker.onclick=g.onclick;shape('title',{},marker).textContent=label}
 }
 if(n)button(list,label,k===scope,()=>select(k))
 }
 if(!list.children.length)list.textContent='No matches in this window';
 const v=scope?data.countries[scope]:totals, num=k=>fmt(v[k]||0);
 $('#scope').textContent=scope?name(scope):'All sources';
 $('#evidence').innerHTML=[
 ['Automation',num('bots')+' malicious bot labels · '+num('browsers')+' suspicious browsers · '+num('headless_n')+' headless. '+num('sweeps')+' sweep sources.'],
 ['AI agents',num('ai_n')+' crawler or tool user-agent matches · '+num('ai_blocks')+' blocked · '+num('ai_review')+' sweep sources with a match.'],
 ['ARTEX',num('art_n')+' literal mentions · '+num('art_blocks')+' blocked · '+num('art_review')+' sweep sources with a mention. No verified tool fingerprint.'],
 ['Human activity',num('manual_n')+' blocks with a positive human indicator. Operator intent remains unknown.'],
 ['Feed','Shared F5 stream · 5 minute collection cycle. Source countries do not establish tenant ownership.'],
 ['Coverage',num('headers')+' user-agent headers in '+num('n')+' requests · '+num('blocks')+' blocked. '+num('mobile')+' Dalvik labels, tracked separately from malicious behavior.']
 ].map(([t,p])=>'<hr><strong>'+t+'</strong><p>'+p+'</p>').join('')
}
select(Object.hasOwn(data.countries,scope)?scope:'');
}
