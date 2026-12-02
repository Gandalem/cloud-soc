const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const scope={window:{},document:{getElementById:()=>null}};
vm.runInNewContext(fs.readFileSync(require('node:path').join(__dirname,'../dashboard.js'),'utf8'),scope);
const {validLayout,count,defaults}=scope.window.CloudSOCDashboard;
test('unknown and unavailable counts never become zero',()=>{
 for(const section of [null,{state:'unavailable',count:0},{state:'no_index',count:0},{state:'ok',count:-1},{state:'ok',count:NaN}])assert.equal(count(section),'미확인');
 assert.equal(count({state:'ok',count:0}),'0');
});
test('layout rejects duplicated widgets arbitrary sources and malformed choices',()=>{
 assert.ok(validLayout(defaults()));
 for(const extra of [{widgets:[]},{widgets:[{id:'alerts',size:'wide'},{id:'alerts',size:'normal'}]},{widgets:[{id:'http://evil.test',size:'normal'}]},{theme:'remote'},{period:15}])assert.equal(!!validLayout({...defaults(),...extra}),false);
});
test('layout has no telemetry source or credentials',()=>{
 const html=fs.readFileSync(require('node:path').join(__dirname,'../dashboard.html'),'utf8');
 assert.match(html,/dashboard-widget-options/);assert.match(html,/구성 저장/);
 const js=fs.readFileSync(require('node:path').join(__dirname,'../dashboard.js'),'utf8');
 assert.doesNotMatch(js,/innerHTML|localStorage|eval\(/);assert.match(js,/최신 표시된|최근 표시된/);
});

test('legacy technical widgets remain readable but are absent from customer defaults',()=>{
 const legacy={...defaults(),widgets:[{id:'pipeline',size:'wide'},{id:'processing',size:'normal'}]};
 assert.ok(validLayout(legacy));
 assert.equal(defaults().widgets.length,6);
 assert.ok(defaults().widgets.every(w=>!['pipeline','processing'].includes(w.id)));
});

function homeBrowser(responder){
 const dom=require('./live-dom.cjs').dom();
 const elements=new Map(),calls=[];
 const get=id=>{
  if(!elements.has(id)){
   const node=dom.element();
   if(id==='dashboard-period')node.value='1440';
   elements.set(id,node);
  }
  return elements.get(id);
 };
 const body=get('body-root');
 body.dataset.dashboard='home';
 const context={
  document:{body,getElementById:get,createElement:dom.element,createElementNS:(_ns,tag)=>dom.element(tag),hidden:false,addEventListener(){},removeEventListener(){}},
  window:{addEventListener(){},removeEventListener(){},navigator:{onLine:true}},
  URLSearchParams,Date,navigator:{onLine:true},
  fetch:async(url,options)=>{calls.push({url,options});return responder(url,options);},
 };
 dom.install(context);
 vm.runInNewContext(fs.readFileSync(require('node:path').join(__dirname,'../dashboard.js'),'utf8'),context);
 return {get,calls,refresh:()=>get('dashboard-refresh').listeners.click(),tick:()=>dom.tick()};
}

const settleDash=()=>new Promise(resolve=>setImmediate(resolve));
const textTree=n=>((n?.textContent||'')+' '+(n?.children||[]).map(textTree).join(' ')).trim();
const baseOps={sections:{pipeline:{coverage:{state:'observed'}},intake:{state:'ok',count:5,buckets:[]},alerts:{state:'ok',count:0,buckets:[],rows:[]}}};
const sampleCases={rows:[{id:'c'.repeat(32),title:'OPEN-CASE-SECRET',priority:'high',status:'investigating'}],counts:{total:1,investigating:1}};
const okJson=data=>({ok:true,status:200,clone(){return this;},json:async()=>data});
const errJson=(status,error='ERR')=>({ok:false,status,clone(){return this;},json:async()=>({error})});

test('role lookup failure never caches admin access and distinguishes unverified, forbidden and admin API failure',async()=>{
 let meRes=errJson(503),agentsRes=okJson({agents:[{status:'recent'},{status:'stale'}]});
 const ui=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return meRes;
  if(url.startsWith('/api/agents/status'))return agentsRes;
  if(url.startsWith('/api/cases'))return okJson(sampleCases);
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return okJson(baseOps);
 });
 await settleDash();await settleDash();
 assert.equal(ui.calls.some(c=>c.url.startsWith('/api/agents/status')),false);
 const firstText=textTree(ui.get('dashboard-grid'));
 assert.match(firstText,/권한 미확인 · 역할 조회 실패/);
 assert.doesNotMatch(firstText,/관리자 전용 항목/);

 meRes=okJson({role:'admin'});
 ui.refresh();
 await settleDash();await settleDash();
 assert.equal(ui.calls.some(c=>c.url.startsWith('/api/agents/status')),true);
 assert.match(textTree(ui.get('dashboard-grid')),/최근 수신 1대 · 전체 2대/);

 const nonAdmin=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return okJson({role:'viewer'});
  if(url.startsWith('/api/cases'))return okJson(sampleCases);
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return okJson(baseOps);
 });
 await settleDash();await settleDash();
 assert.equal(nonAdmin.calls.some(c=>c.url.startsWith('/api/agents/status')),false);
 assert.match(textTree(nonAdmin.get('dashboard-grid')),/관리자 전용 항목/);

 const apiDown=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return okJson({role:'admin'});
  if(url.startsWith('/api/agents/status'))return errJson(503);
  if(url.startsWith('/api/cases'))return okJson(sampleCases);
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return okJson(baseOps);
 });
 await settleDash();await settleDash();
 assert.match(textTree(apiDown.get('dashboard-grid')),/수신 현황 API 장애 \(503\)/);
});

test('home cases widget clears existing cases on 401 and 403 while retaining previous cases on 503',async()=>{
 let casesRes=okJson(sampleCases);
 const ui=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return okJson({role:'viewer'});
  if(url.startsWith('/api/cases'))return casesRes;
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return okJson(baseOps);
 });
 await settleDash();await settleDash();
 assert.match(textTree(ui.get('dashboard-grid')),/OPEN-CASE-SECRET/);

 casesRes=errJson(503);
 ui.refresh();
 await settleDash();await settleDash();
 let txt=textTree(ui.get('dashboard-grid'));
 assert.match(txt,/OPEN-CASE-SECRET/);
 assert.match(txt,/사건 목록을 일시적으로 조회하지 못했습니다 \(503\)/);

 casesRes=errJson(403);
 ui.refresh();
 await settleDash();await settleDash();
 txt=textTree(ui.get('dashboard-grid'));
 assert.doesNotMatch(txt,/OPEN-CASE-SECRET/);
 assert.match(txt,/권한이 없어 기존 목록을 비웠습니다/);

 let ui401Cases=okJson(sampleCases);
 const ui401=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return okJson({role:'viewer'});
  if(url.startsWith('/api/cases'))return ui401Cases;
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return okJson(baseOps);
 });
 await settleDash();await settleDash();
 assert.match(textTree(ui401.get('dashboard-grid')),/OPEN-CASE-SECRET/);
 ui401Cases=errJson(401);
 ui401.refresh();
 await settleDash();await settleDash();
 txt=textTree(ui401.get('dashboard-grid'));
 assert.doesNotMatch(txt,/OPEN-CASE-SECRET/);
 assert.match(txt,/세션이 만료되어 사건 목록을 비웠습니다/);
});

test('cases 401 and 403 immediately clear existing cases and counts even when operations returns 503 or sections unavailable',async()=>{
 let opsRes=okJson(baseOps),casesRes=okJson(sampleCases);
 const ui=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return okJson({role:'viewer'});
  if(url.startsWith('/api/cases'))return casesRes;
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return opsRes;
 });
 await settleDash();await settleDash();
 assert.match(textTree(ui.get('dashboard-grid')),/OPEN-CASE-SECRET/);

 // Pure 503 preserves existing cases and count
 opsRes=errJson(503);
 casesRes=errJson(503);
 ui.refresh();
 await settleDash();await settleDash();
 let txt=textTree(ui.get('dashboard-grid'));
 assert.match(txt,/OPEN-CASE-SECRET/);
 assert.match(txt,/진행 중 사건\s*1/);
 assert.match(ui.get('dashboard-error').textContent,/관제 데이터를 조회하지 못했습니다/);

 // Mixed operations 503 + cases 403 immediately clears cases table and open-case count
 casesRes=errJson(403);
 ui.refresh();
 await settleDash();await settleDash();
 txt=textTree(ui.get('dashboard-grid'));
 assert.doesNotMatch(txt,/OPEN-CASE-SECRET/);
 assert.match(txt,/사건 조회 권한 없음/);
 assert.match(txt,/사건 목록 조회 권한이 없어 기존 목록을 비웠습니다/);
 assert.match(ui.get('dashboard-error').textContent,/관제 데이터를 조회하지 못했습니다/);

 // Recover, then test sections.alerts unavailable + cases 401 immediate wipe
 opsRes=okJson(baseOps);
 casesRes=okJson(sampleCases);
 ui.refresh();
 await settleDash();await settleDash();
 assert.match(textTree(ui.get('dashboard-grid')),/OPEN-CASE-SECRET/);

 opsRes=okJson({sections:{pipeline:{coverage:{state:'observed'}},intake:{state:'ok',count:5,buckets:[]},alerts:{state:'unavailable'}}});
 casesRes=errJson(401);
 ui.refresh();
 await settleDash();await settleDash();
 txt=textTree(ui.get('dashboard-grid'));
 assert.doesNotMatch(txt,/OPEN-CASE-SECRET/);
 assert.match(txt,/세션 만료 · 재로그인 필요/);
 assert.match(txt,/세션이 만료되어 사건 목록을 비웠습니다/);
});

test('revoking cases access invalidates pending refresh callback and snapshot so clicking after subsequent cases 503 never restores revoked cases',async()=>{
 const alertOne={id:'al-1',rule:'AUTH-001',title:'ALERT-ONE',timestamp:'2026-10-01T00:00:00Z',risk_level:'high',event_count:1};
 const alertTwo={id:'al-2',rule:'AUTH-002',title:'AFTER-503-ALERT',timestamp:'2026-10-01T00:01:00Z',risk_level:'high',event_count:2};
 let opsRes=okJson({...baseOps,sections:{...baseOps.sections,alerts:{state:'ok',count:1,buckets:[],rows:[alertOne]}}});
 let casesRes=okJson({rows:[{id:'c'.repeat(32),title:'PRE-REVOKE-CASE',priority:'high',status:'investigating'}],counts:{total:1,investigating:1}});
 const ui=homeBrowser(url=>{
  if(url.startsWith('/api/auth/me'))return okJson({role:'viewer'});
  if(url.startsWith('/api/cases'))return casesRes;
  if(url.startsWith('/api/dashboard-data/geo'))return okJson({state:'ok',total:0,located:0,internal:0,countries:[]});
  return opsRes;
 });
 await settleDash();await settleDash();
 assert.match(textTree(ui.get('dashboard-grid')),/PRE-REVOKE-CASE/);

 // Poll offers a pending refresh holding a newer cases snapshot before revocation
 casesRes=okJson({rows:[{id:'d'.repeat(32),title:'PENDING-REVOKED-CASE',priority:'high',status:'new'}],counts:{total:1,investigating:0}});
 await ui.tick();
 await settleDash();await settleDash();
 const pendingBtn=ui.get('dashboard-updated').parentElement.querySelector('button.live-pending');
 assert.ok(pendingBtn&&!pendingBtn.hidden);

 // Revoking cases access (403) clears pending offer and wipes cases immediately
 casesRes=errJson(403);
 await ui.tick();
 await settleDash();await settleDash();
 assert.equal(pendingBtn.hidden,true);
 assert.doesNotMatch(textTree(ui.get('dashboard-grid')),/PRE-REVOKE-CASE|PENDING-REVOKED-CASE/);

 // Subsequent cases 503 paired with a new alert offers pending alert update, clicking must never restore revoked cases
 opsRes=okJson({...baseOps,sections:{...baseOps.sections,alerts:{state:'ok',count:2,buckets:[],rows:[alertTwo,alertOne]}}});
 casesRes=errJson(503);
 await ui.tick();
 await settleDash();await settleDash();
 assert.equal(pendingBtn.hidden,false);
 pendingBtn.listeners.click();
 await settleDash();
 const finalTxt=textTree(ui.get('dashboard-grid'));
 assert.match(finalTxt,/AFTER-503-ALERT/);
 assert.doesNotMatch(finalTxt,/PRE-REVOKE-CASE|PENDING-REVOKED-CASE/);
 assert.match(finalTxt,/사건 목록을 일시적으로 조회하지 못했습니다 \(503\)/);
});
