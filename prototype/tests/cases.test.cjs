const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const {randomUUID}=require('node:crypto');
const settle=()=>new Promise(resolve=>setImmediate(resolve));
const id='a'.repeat(32),row={id,title:'<img src=x>',organization:'school',priority:'high',status:'new',owner:null,verdict:'unreviewed',version:1,created_at:'2026-09-22T01:00:00Z'};
const detail={case:row,alerts:[],history:[],history_next:null,actor:'admin'};
const ok=data=>()=>({ok:true,json:async()=>data});
function browser(script,responses,search='?case='+id,options={}){
  const dom=require('./live-dom.cjs').dom();
  const elements=new Map(),calls=[],locations=[];
  function element(tag){return dom.element(tag);}
  const get=name=>{
    if(!elements.has(name)){
      const node=element();
      if(name==='work-owner'){
        let selected='';
        Object.defineProperty(node,'value',{get(){return selected;},set(value){selected=node.children.some(option=>option.value===value)?value:'';}});
      }
      elements.set(name,node);
    }
    return elements.get(name);
  };
  const context={document:{body:{dataset:{caseListPage:options.page}},getElementById:get,createElement:element},window:{location:{search,hash:options.hash},history:{replaceState(_a,_b,url){locations.push(url);}},addEventListener(){}},URLSearchParams,Date,crypto:{randomUUID},FormData:class{*[Symbol.iterator](){yield['status',options.status??'open'];yield['sort','priority'];}},fetch:async(url,options)=>{if(script==='investigation.js'&&options.signal)return new Promise(()=>{});calls.push({url,options});return responses.shift()();}};
  if (script === 'investigation.js') {
    // The real page loads this shared presentation module before investigation.js.
    vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../mall-alerts.js'),'utf8'),context);
  }
  dom.install(context);
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../'+script),'utf8'),context);
  return {get,calls,locations};
}
test('workbench has no demo script or save-disabled placeholder',()=>{
  const html=fs.readFileSync(path.join(__dirname,'../workbench.html'),'utf8');assert.ok(html.includes('investigation.js'));assert.ok(!html.includes('demo-data.js'));
});

test('investigation keeps attack limits visible and folds evidence and calculation details',async()=>{
  const alert={id:'fixture',rule:'ATTACK-02',title:'정찰 의심'};
  const payload={alert,condition:{event_count:20,threshold:20,time_window_seconds:300},rule_version:'version-canary',
    assessment:{reason:'call_count_and_api_diversity',observed_count:20,distinct_count:4,limitations:['no_user_agent_or_normal_activity_baseline']},
    risk:{score:45,level:'medium',version:'risk-canary',factors:[{name:'rule_severity',points:45}]},evidence_count:20,evidence_limit:0};
  const ui=browser('investigation.js',[ok({case_id:null}),ok(payload),ok(payload)],'?alert=fixture');await settle();await settle();
  const text=n=>(n.textContent||'')+n.children.map(text).join(' ');
  const contents=ui.get('case-alerts').children[0].children[2];
  assert.match(text(contents),/공격 성공 미확정/);
  assert.match(text(contents),/API 호출 20건.*API 4종/);
  assert.match(text(contents),/평소 활동과의 차이는 평가하지/);
  assert.ok(contents.children.some(n=>n.children[0]?.textContent==='근거 로그 보기 (20건)'));
  assert.ok(contents.children.some(n=>n.children[0]?.textContent==='점수 계산'));
  assert.ok(!contents.children.filter(n=>n.tagName!=='DETAILS').some(n=>n.textContent?.includes('risk-canary')));
});
test('conflict preserves memo and sends server version, not actor',async()=>{
  const ui=browser('investigation.js',[ok(detail),()=>({ok:false,status:409,json:async()=>({code:'case_version_conflict',error:'PRIVATE_CANARY'})})]);await settle();
  ui.get('work-note').value='Analyst draft';ui.get('case-work-form').listeners.submit({preventDefault(){}});await settle();
  const sent=JSON.parse(ui.calls[1].options.body);assert.equal(sent.version,1);assert.ok(!('actor'in sent));assert.equal(ui.get('work-note').value,'Analyst draft');assert.match(ui.get('investigation-error').textContent,/다른 수정/);assert.ok(!ui.get('investigation-error').textContent.includes('PRIVATE_CANARY'));
});
test('note-only save preserves a different or retired current owner',async()=>{
  for(const assigned of ['analyst-a','retired-user']){
    const owned={...row,owner:assigned};
    const ui=browser('investigation.js',[ok({...detail,case:owned}),ok({...owned,version:2}),ok({...detail,case:{...owned,version:2}})]);await settle();
    assert.ok(ui.get('work-owner').children.some(option=>option.value===assigned));
    assert.equal(ui.get('work-owner').value,assigned);
    ui.get('work-note').value='Note only';ui.get('case-work-form').listeners.submit({preventDefault(){}});await settle();
    const sent=JSON.parse(ui.calls[1].options.body);assert.equal(sent.note,'Note only');assert.ok(!Object.hasOwn(sent,'owner'));
    assert.equal(ui.get('work-owner').value,assigned);
  }
});
test('explicit owner reassignment and unassignment are sent',async()=>{
  for(const selected of ['admin','']){
    const owned={...row,owner:'analyst-a'},updated={...owned,owner:selected||null,version:2};
    const ui=browser('investigation.js',[ok({...detail,case:owned}),ok(updated),ok({...detail,case:updated})]);await settle();
    ui.get('work-owner').value=selected;ui.get('case-work-form').listeners.submit({preventDefault(){}});await settle();
    assert.equal(JSON.parse(ui.calls[1].options.body).owner,selected||null);
  }
});
test('uncertain save retries with same key and clears note only on success',async()=>{
  const ui=browser('investigation.js',[ok(detail),()=>{throw new TypeError('Network error');},ok({...row,version:2}),ok({...detail,case:{...row,version:2}})]);await settle();
  ui.get('work-note').value='Save me';ui.get('case-work-form').listeners.submit({preventDefault(){}});await settle();
  ui.get('case-work-form').listeners.submit({preventDefault(){}});await settle();
  assert.equal(ui.calls[1].options.headers['Idempotency-Key'],ui.calls[2].options.headers['Idempotency-Key']);assert.equal(ui.get('work-note').value,'');
});
test('linking an alert does not discard unsaved memo',async()=>{
  const ui=browser('investigation.js',[ok(detail),ok({...row,version:2}),ok({...detail,case:{...row,version:2}})]);await settle();
  ui.get('work-note').value='Still a draft';ui.get('case-link-id').value='another-alert';ui.get('case-link-form').listeners.submit({preventDefault(){}});await settle();
  assert.equal(ui.get('work-note').value,'Still a draft');assert.equal(JSON.parse(ui.calls[1].options.body).alert_id,'another-alert');
});
test('existing alert resolves saved case and creates nothing automatically',async()=>{
  const ui=browser('investigation.js',[ok({case_id:id}),ok(detail)],'?alert=fixture');await settle();
  assert.equal(ui.calls.length,2);assert.ok(ui.calls.every(c=>!c.options.method));assert.equal(ui.get('case-title').textContent,row.title);
});
test('queue preserves filters and previous text nodes on refresh errors',async()=>{
  const ui=browser('cases.js',[ok({rows:[row],counts:{total:1,open:1,unassigned:1,investigating:0},has_next:false}),()=>({ok:false,status:503})],'');await settle();
  const link=ui.get('case-rows').children[0].children[0].children[0];assert.equal(link.textContent,row.title);assert.ok(link.href.includes('return='));
  ui.get('case-filters').listeners.submit({preventDefault(){}});await settle();assert.equal(ui.get('case-rows').children.length,1);assert.equal(ui.get('case-error').hidden,false);
});
test('return URL cannot escape local case queue',async()=>{
  const ui=browser('investigation.js',[ok(detail)],'?case='+id+'&return='+encodeURIComponent('https://evil.example/?x=1&case_status=closed'));await settle();
  assert.equal(ui.get('case-back').href,'cases.html?case_status=closed#case-queue');
});

test('all live investigation menus point to independent case list',()=>{
  const {markup}=require('../shell.js');
  for(const file of ['index.html','logs.html','agents.html','agent-status.html','collection-health.html','workbench.html','cases.html']){
    const html=fs.readFileSync(path.join(__dirname,'../'+file),'utf8');
    assert.match(html,/src="shell.js"/);
    const menus=[...markup('/'+file,'').matchAll(/<a\b([^>]+)>사건 조사<\/a>/g)];
    assert.ok(menus.length>0,file);
    for(const [,attributes] of menus)assert.match(attributes,/href="cases\.html"/,file);
  }
  const html=fs.readFileSync(path.join(__dirname,'../cases.html'),'utf8');
  assert.match(html,/<h1>사건 조사<\/h1>/);
  assert.match(markup('/cases.html',''),/href="cases.html" aria-current="page"/);
  assert.ok(html.includes('cases.js'));
  assert.ok(!html.includes('operations.js')&&!html.includes('demo-data.js'));
});

test('independent list stays on cases route and returns exact all filter plus page',async()=>{
  const ui=browser('cases.js',[ok({rows:[row],counts:{total:1,open:1,unassigned:1,investigating:0},has_next:false})],'?case_page=2',{page:'cases.html',status:''});await settle();
  assert.match(ui.locations[0],/^cases\.html\?/);
  const href=ui.get('case-rows').children[0].children[0].children[0].getAttribute('href');
  const query=new URLSearchParams(href.split('?')[1]);
  assert.equal(query.get('return_page'),'cases.html');
  assert.equal(new URLSearchParams(query.get('return')).get('case_status'),'',href);
  const detailUI=browser('investigation.js',[ok(detail)],'?'+query);await settle();
  assert.equal(detailUI.get('case-back').href,'cases.html?case_status=&case_sort=priority&case_page=2#case-queue');
});

test('overview queue keeps its source and does not steal alert anchor',async()=>{
  const ui=browser('cases.js',[ok({rows:[row],counts:{total:1,open:1,unassigned:1,investigating:0},has_next:false})],'',{hash:'#ops-alerts'});await settle();
  assert.match(ui.locations[0],/^index\.html\?.*#ops-alerts$/);
  const href=ui.get('case-rows').children[0].children[0].children[0].getAttribute('href');
  const query=new URLSearchParams(href.split('?')[1]);assert.equal(query.get('return_page'),'index.html');
  const detailUI=browser('investigation.js',[ok(detail)],'?'+query);await settle();
  assert.match(detailUI.get('case-back').href,/^index\.html\?.*#dashboard-grid$/);
});

test('personal dashboard evidence returns to its dashboard without an external redirect',async()=>{
  const ui=browser('investigation.js',[ok(detail)],'?case='+id+'&return_page=dashboard.html');await settle();
  assert.equal(ui.get('case-back').href,'dashboard.html?#dashboard-grid');
  assert.equal(ui.get('case-back').textContent,'내 대시보드로');
});

test('empty list, direct detail and untrusted return page never redirect to overview',async()=>{
  const ui=browser('cases.js',[ok({rows:[],counts:{total:0,open:0,unassigned:0,investigating:0},has_next:false})],'',{page:'cases.html'});await settle();
  assert.match(ui.get('case-counts').textContent,/해당 사건 없음/);
  assert.match(ui.locations[0],/^cases\.html\?/);
  const direct=browser('investigation.js',[],'');await settle();
  assert.equal(direct.calls.length,0);assert.match(direct.get('investigation-status').textContent,/선택한 사건이 없습니다/);
  assert.match(direct.get('case-back').href,/^cases\.html/);
  const hostile=browser('investigation.js',[ok(detail)],'?case='+id+'&return_page=https://evil.example');await settle();
  assert.equal(hostile.get('case-back').href,'cases.html?#case-queue');
});

function liveInvestigationBrowser(responses,search='?case='+id){
  const dom=require('./live-dom.cjs').dom();
  const elements=new Map(),calls=[];
  function element(tag){return dom.element(tag);}
  const get=name=>{
    if(!elements.has(name)){
      const node=element();
      if(name==='work-owner'){
        let selected='';
        Object.defineProperty(node,'value',{get(){return selected;},set(value){selected=node.children.some(option=>option.value===value)?value:'';}});
      }
      elements.set(name,node);
    }
    return elements.get(name);
  };
  const context={
    document:{
      documentElement:{dataset:{theme:'light'}},
      body:get('body-root'),
      getElementById:get,
      createElement:element,
      createElementNS:element,
      hidden:false,
      addEventListener(){},
      removeEventListener(){},
    },
    window:{location:{search,href:'workbench.html'+search,hash:''},history:{replaceState(){}},addEventListener(){},removeEventListener(){}},
    URLSearchParams,Date,crypto:{randomUUID},navigator:{onLine:true},
    fetch:async(url,options)=>{calls.push({url,options});return responses.shift()();},
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../mall-alerts.js'),'utf8'),context);
  dom.install(context);
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../attack-graph.js'),'utf8'),context);
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../investigation.js'),'utf8'),context);
  const pollNow=()=>get('investigation-status').parentElement.querySelectorAll('.live-controls button')[1].listeners.click();
  return {get,calls,pollNow,tick:()=>dom.tick()};
}

const fullText=n=>((n?.textContent||'')+' '+(n?.children||[]).map(fullText).join(' ')).trim();
const statusError=status=>()=>({ok:false,status,json:async()=>({error:'ERR_'+status})});

test('open case clears all sensitive DOM, graph panels, pending and rejects late responses on 401, 403 and single-case 404',async()=>{
  const alertRow={id:'al-secret',snapshot:{title:'SECRET_ALERT',timestamp:'2026-10-01T00:00:00Z',event_count:7,organization:'secret-org',source_ip:'203.0.113.99'}};
  const fullCase={case:{...row,title:'SECRET_CASE_TITLE',organization:'secret-org',owner:'analyst-secret',priority:'critical',status:'investigating',verdict:'malicious'},alerts:[alertRow],history:[{at:'2026-10-01T00:00:00Z',actor:'analyst-secret',version:1,action:'created',changes:{title:'SECRET_CASE_TITLE'},note:'SECRET_HIST_NOTE'}],history_next:null,actor:'admin'};
  const fullAlert={alert:{...alertRow.snapshot,id:'al-secret',rule:'ATTACK-01'},condition:{event_count:7},mitre:{tactics:['Credential Access'],techniques:[{id:'T1110',name:'SECRET_TECHNIQUE',tactic:'Credential Access'}]},evidence_count:0,evidence_limit:0};

  // 1) 401 on live refresh clears all sensitive DOM + graph/MITRE/timeline while dropping late alert 200 response
  let releaseLateAlert;
  const ui401=liveInvestigationBrowser([
    ok(fullCase),
    ()=>new Promise(resolve=>{releaseLateAlert=resolve;}),
    ok(fullCase),
    statusError(401),
  ]);
  await settle();await settle();
  assert.equal(ui401.get('case-title').textContent,'SECRET_CASE_TITLE');
  ui401.get('work-note').value='SECRET_UNSAVED_MEMO';
  ui401.get('graph-search').value='secret-org';
  ui401.get('case-alerts').children[0].children[0].listeners.click();
  await settle();
  ui401.pollNow();
  await settle();await settle();

  for(const idKey of ['case-title','case-summary','meta-status','meta-owner','meta-org','meta-alerts','case-alerts','case-history','attack-graph-canvas','graph-node-inspector','attack-timeline','attack-mitre']){
    assert.ok(!fullText(ui401.get(idKey)).includes('SECRET_'),`${idKey} must be wiped on 401`);
  }
  assert.equal(ui401.get('case-priority-badge').hidden,true);
  assert.equal(ui401.get('case-work-panel').hidden,true);
  assert.equal(ui401.get('work-note').value,'');
  assert.equal(ui401.get('graph-search').value,'');
  assert.match(ui401.get('investigation-error').textContent,/세션이 만료되었습니다/);

  releaseLateAlert({ok:true,json:async()=>fullAlert});
  await settle();await settle();
  for(const idKey of ['case-alerts','attack-graph-canvas','attack-mitre','attack-timeline']){
    assert.ok(!fullText(ui401.get(idKey)).includes('SECRET_'),`Late response must not repopulate ${idKey}`);
  }

  // 2) 403 on live refresh clears all sensitive DOM
  const ui403=liveInvestigationBrowser([ok(fullCase),ok(fullCase),statusError(403)]);
  await settle();await settle();
  ui403.get('work-note').value='MEMO_403';
  ui403.pollNow();
  await settle();await settle();
  assert.equal(ui403.get('work-note').value,'');
  assert.equal(ui403.get('case-work-panel').hidden,true);
  assert.ok(!fullText(ui403.get('case-title')).includes('SECRET_'));
  assert.match(ui403.get('investigation-error').textContent,/권한이 없습니다/);

  // 3) Single-case 404 (via reload and via live) wipes all sensitive DOM and blocks late alert response
  let releaseLate404;
  const ui404=liveInvestigationBrowser([
    ok(fullCase),
    ()=>new Promise(resolve=>{releaseLate404=resolve;}),
    ok(fullCase),
    statusError(404),
  ]);
  await settle();await settle();
  ui404.get('work-note').value='MEMO_404';
  ui404.get('case-alerts').children[0].children[0].listeners.click();
  await settle();
  ui404.get('case-reload').listeners.click();
  await settle();await settle();
  for(const idKey of ['case-title','case-summary','meta-org','case-alerts','case-history','attack-graph-canvas','attack-mitre','attack-timeline']){
    assert.ok(!fullText(ui404.get(idKey)).includes('SECRET_'),`${idKey} must be wiped on single-case 404`);
  }
  assert.equal(ui404.get('work-note').value,'');
  assert.equal(ui404.get('case-work-panel').hidden,true);
  assert.match(ui404.get('investigation-error').textContent,/찾을 수 없거나|권한·범위 밖/);
  releaseLate404({ok:true,json:async()=>fullAlert});
  await settle();await settle();
  assert.ok(!fullText(ui404.get('attack-mitre')).includes('SECRET_TECHNIQUE'));

  const ui404Live=liveInvestigationBrowser([ok(fullCase),ok(fullCase),statusError(404)]);
  await settle();await settle();
  ui404Live.pollNow();
  await settle();await settle();
  assert.ok(!fullText(ui404Live.get('case-title')).includes('SECRET_'));
  assert.equal(ui404Live.get('case-work-panel').hidden,true);
  assert.match(ui404Live.get('investigation-error').textContent,/찾을 수 없거나|권한·범위 밖/);
});

test('open case retains sensitive DOM, memo and graph on transient 503 and recovers on 200',async()=>{
  const alertRow={id:'al-keep',snapshot:{title:'KEEP_ALERT',timestamp:'2026-10-01T00:00:00Z',event_count:3,organization:'school'}};
  const fullCase={case:{...row,title:'KEEP_CASE_TITLE',organization:'school',owner:'admin',priority:'high',status:'investigating',verdict:'unreviewed'},alerts:[alertRow],history:[],history_next:null,actor:'admin'};
  const ui=liveInvestigationBrowser([
    ok(fullCase),
    ok(fullCase),
    statusError(503),
    statusError(503),
    ok(fullCase),
  ]);
  await settle();await settle();
  ui.get('work-note').value='Keep during 503';
  ui.pollNow();
  await settle();await settle();
  assert.equal(ui.get('case-title').textContent,'KEEP_CASE_TITLE');
  assert.equal(ui.get('work-note').value,'Keep during 503');
  assert.equal(ui.get('case-work-panel').hidden,false);
  assert.ok(fullText(ui.get('attack-timeline')).includes('KEEP_ALERT'));
  assert.match(ui.get('investigation-error').textContent,/유지됩니다/);

  ui.get('case-reload').listeners.click();
  await settle();await settle();
  assert.equal(ui.get('case-title').textContent,'KEEP_CASE_TITLE');
  assert.equal(ui.get('work-note').value,'Keep during 503');

  ui.pollNow();
  await settle();await settle();
  assert.equal(ui.get('investigation-error').hidden,true);
  assert.equal(ui.get('case-title').textContent,'KEEP_CASE_TITLE');
});

test('manual reload 503 followed by automatic 200 preserves memo and keeps existing alert detail buttons working',async()=>{
  const alertRow={id:'al-manual-503',snapshot:{title:'MANUAL_503_ALERT',timestamp:'2026-10-01T00:00:00Z',event_count:5,organization:'school'}};
  const fullCase={case:{...row,title:'MANUAL_503_CASE',organization:'school',owner:'admin',priority:'high',status:'investigating',verdict:'unreviewed'},alerts:[alertRow],history:[],history_next:null,actor:'admin'};
  const fullAlert={alert:{...alertRow.snapshot,id:'al-manual-503',rule:'ATTACK-MANUAL-503'},condition:{event_count:5,threshold:3,time_window_seconds:600},mitre:{tactics:['Execution'],techniques:[{id:'T1059',name:'Command Shell',tactic:'Execution'}]},evidence_count:0,evidence_limit:0};
  const ui=liveInvestigationBrowser([
    ok(fullCase),
    ok(fullCase),
    statusError(503),
    ok(fullCase),
    ok(fullAlert),
  ]);
  await settle();await settle();
  ui.get('work-note').value='Preserve across manual 503 + auto 200';

  // Manual reload hits 503 -> must preserve case, memo, and keep live polling active
  ui.get('case-reload').listeners.click();
  await settle();await settle();
  assert.equal(ui.get('case-title').textContent,'MANUAL_503_CASE');
  assert.equal(ui.get('work-note').value,'Preserve across manual 503 + auto 200');
  assert.match(ui.get('investigation-error').textContent,/유지됩니다/);
  assert.equal(ui.get('investigation-status').textContent,'조회 실패 · 기존 내용 유지');

  // Next automatic 5s poll returns 200 -> hides error, keeps memo, and keeps existing alert button functional
  await ui.tick();
  await settle();await settle();
  assert.equal(ui.get('investigation-error').hidden,true);
  assert.equal(ui.get('investigation-status').textContent,'조회 완료');
  assert.equal(ui.get('work-note').value,'Preserve across manual 503 + auto 200');

  ui.get('case-alerts').children[0].children[0].listeners.click();
  await settle();await settle();
  assert.match(fullText(ui.get('case-alerts')),/ATTACK-MANUAL-503/);
  assert.match(fullText(ui.get('attack-mitre')),/T1059/);
});
