/* Fixed widget catalogue; persisted layout contains no telemetry or query scope. */
(() => {
  'use strict';
  const titles = {overview:'관제 요약',intake:'로그 수신 추이',trend:'경보 추이',severity:'최근 경보 심각도',alerts:'최근 경보',cases:'진행 중인 사건'};
  const ids=Object.keys(titles), knownIds=[...ids,'pipeline','processing'], $=id=>document.getElementById(id);
  const copy=value=>JSON.parse(JSON.stringify(value));
  const defaults=()=>({name:'내 대시보드',period:1440,theme:'light',widgets:ids.map(id=>({id,size:['overview','alerts'].includes(id)?'wide':'normal'}))});
  const numeric=value=>Number.isSafeInteger(value)&&value>=0;
  const time=value=>typeof value==='string'&&Number.isFinite(Date.parse(value))?new Date(value).toLocaleString('ko-KR',{timeZone:'Asia/Seoul',hour12:false}):'미확인';
  const count=section=>section?.state==='ok'&&numeric(section.count)?section.count.toLocaleString('ko-KR'):'미확인';
  function validLayout(layout) {return layout&&typeof layout.name==='string'&&layout.name.length>0&&layout.name.length<=48&&[60,1440,10080].includes(layout.period)&&['light','dark'].includes(layout.theme)&&Array.isArray(layout.widgets)&&layout.widgets.length>0&&layout.widgets.length<=knownIds.length&&new Set(layout.widgets.map(w=>w?.id)).size===layout.widgets.length&&layout.widgets.every(w=>knownIds.includes(w?.id)&&['normal','wide'].includes(w.size));}
  window.CloudSOCDashboard={validLayout,count,defaults};
  if(!$('dashboard-grid'))return;
  const personal=document.body.dataset.dashboard==='personal';
  let saved={revision:0,layout:defaults()},layout=defaults(),draft=[],data=null,cases=null,casesError=null,geo=null,agents=null,selectedCountry=null,countryLogs=null,editing=false,ready=!personal,expandedAlerts=false,lastAgentsAt=0,agentsAccess=null;
  let pendingVisuals=[],freshAlertIds=new Set();
  const alertTracker=window.CloudSOCLive?.createTracker?window.CloudSOCLive.createTracker(500):null;
  function node(tag,text,cls) {const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;}
  function link(label,href,cls) {const e=node('a',label,cls);e.href=href;return e;}
  function svg(tag,attrs={}) {const e=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const[k,v]of Object.entries(attrs))e.setAttribute(k,String(v));return e;}
  async function request(path,options={}) {const doFetch=(!options.method||options.method==='GET')&&window.CloudSOCLive?.dedupFetch?window.CloudSOCLive.dedupFetch:fetch;const r=await doFetch(path,{credentials:'same-origin',cache:'no-store',...options});let body={};try{body=await r.json();}catch{}if(!r.ok){const e=new Error(body.error||'조회하지 못했습니다. 연결과 권한을 확인하세요.');e.status=r.status;throw e;}return body;}
  function unavailable(box,section) {box.append(node('p',section?.state==='no_index'?'저장된 기록이 없습니다.':'조회 권한·연결·측정 상태를 확인하세요.','dash-empty'));}

  function series(box,section,colorKey='blue',label='문서 수',keyId='series') {
    if(section?.state!=='ok'||!numeric(section.count)||!Array.isArray(section.buckets)||section.buckets.length>1000||section.buckets.some(b=>!numeric(b.count)||!Number.isFinite(Date.parse(b.time)))){unavailable(box,section);return;}
    if(!section.buckets.length){box.append(node('p','조회 기간의 기록이 없습니다.','dash-empty'));return;}
    const values=section.buckets,max=Math.max(...values.map(b=>b.count)),scale=Math.max(1,max);
    box.append(node('div','기간 합계 '+count(section)+'건 · 최대 구간 '+max.toLocaleString('ko-KR')+'건','dash-chart-total'));
    if(window.CloudSOCVisuals?.renderSeries&&window.echarts){
      const canvas=node('div',undefined,'soc-echart-box');
      canvas.dataset.liveKey='chart-'+keyId;
      canvas.setAttribute('data-live-preserve','canvas');
      canvas.setAttribute('role','img');
      canvas.setAttribute('aria-label',label+' 시계열 차트. 합계 '+section.count+'건');
      box.append(canvas);
      pendingVisuals.push({key:'chart-'+keyId,run:el=>window.CloudSOCVisuals.renderSeries(el,values,{type:colorKey==='rose'?'bar':'line',colorKey,label})});
      return;
    }
    const chart=svg('svg',{viewBox:'0 0 600 160',role:'img','aria-label':'시간별 문서 수. 합계 '+section.count+'건',class:'dash-chart'});
    for(const y of [20,70,120])chart.append(svg('line',{x1:0,x2:600,y1:y,y2:y,class:'grid-line'}));
    const points=values.map((b,i)=>[values.length===1?300:i*600/(values.length-1),145-b.count/scale*130]);
    chart.append(svg('polygon',{points:[[points[0][0],150],...points,[points.at(-1)[0],150]].map(p=>p.join(',')).join(' '),class:'area'}),svg('polyline',{points:points.map(p=>p.join(',')).join(' '),class:'trace'}));
    values.forEach((b,i)=>{const p=svg('circle',{cx:points[i][0],cy:points[i][1],r:values.length===1?4:1.5});p.append(svg('title'));p.firstChild.textContent=time(b.time)+' · '+b.count+'건';chart.append(p);});
    const axis=node('div',undefined,'dash-axis');axis.append(node('span',time(values[0].time)),node('span',time(values.at(-1).time)));box.append(chart,axis);
  }

  const colors=['#f43f5e','#f97316','#eab308','#38bdf8','#64748b'];
  function ring(box,parts,caption,palette=colors) {
    const total=parts.reduce((n,p)=>n+p.count,0);if(!total){box.append(node('p','조회 기간의 경보가 0건입니다.','dash-empty'));return;}
    const nonZero=parts.filter(p=>p.count>0);
    if(window.CloudSOCVisuals?.renderBreakdown&&window.echarts){
      const canvas=node('div',undefined,'soc-echart-box soc-echart-sm');
      canvas.dataset.liveKey='chart-severity';
      canvas.setAttribute('data-live-preserve','canvas');
      canvas.setAttribute('role','img');
      canvas.setAttribute('aria-label',nonZero.map(p=>p.title+' '+p.count+'건').join(', '));
      box.append(canvas,node('p',caption,'dash-subtitle'));
      const activeColors=nonZero.map(p=>palette[parts.indexOf(p)%palette.length]);
      pendingVisuals.push({key:'chart-severity',run:el=>window.CloudSOCVisuals.renderBreakdown(el,nonZero,{type:'donut',colors:activeColors})});
      return;
    }
    const wrap=node('div',undefined,'dash-meter'),chart=svg('svg',{viewBox:'0 0 160 160',role:'img','aria-label':parts.map(p=>p.title+' '+p.count+'건').join(', '),class:'dash-ring'});
    chart.append(svg('circle',{cx:80,cy:80,r:56,class:'ring-track'}));let offset=0;const length=2*Math.PI*56;
    parts.forEach((p,i)=>{const arc=length*p.count/total;chart.append(svg('circle',{cx:80,cy:80,r:56,stroke:palette[i%palette.length],'stroke-dasharray':arc+' '+(length-arc),'stroke-dashoffset':-offset,transform:'rotate(-90 80 80)'}));offset+=arc;});
    const label=svg('text',{x:80,y:88});label.textContent=total.toLocaleString('ko-KR');chart.append(label);
    const legend=node('ul',undefined,'dash-legend');parts.forEach((p,i)=>{const row=node('li'),name=node('span'),swatch=svg('svg',{width:9,height:9,'aria-hidden':true});swatch.append(svg('rect',{width:9,height:9,fill:palette[i%palette.length],rx:2}));name.append(swatch,document.createTextNode(' '+p.title));row.append(name,node('strong',p.count.toLocaleString('ko-KR')+'건'));legend.append(row);});wrap.append(chart,legend);box.append(wrap,node('p',caption,'dash-subtitle'));
  }

  function table(box,headers,rows) {const scroll=node('div',undefined,'dash-table-scroll');scroll.tabIndex=0;scroll.setAttribute('aria-label',headers.join(' · '));const t=node('table'),head=node('tr');headers.forEach(h=>head.append(node('th',h)));const thead=node('thead');thead.append(head);t.append(thead);const body=node('tbody');rows.forEach(cells=>{const row=node('tr');cells.forEach((v,i)=>{const td=node('td',undefined,i===1?'dash-title':'');td.append(typeof v==='string'?document.createTextNode(v):v);row.append(td);});body.append(row);});t.append(body);scroll.append(t);box.append(scroll);}

  function kpiRingSvg(ratio,strokeColor){
    const pct=Math.max(0,Math.min(1,ratio)),r=20,c=2*Math.PI*r;
    const s=svg('svg',{viewBox:'0 0 52 52',class:'kpi-mini-ring','aria-hidden':'true'});
    s.append(svg('circle',{cx:26,cy:26,r,class:'kpi-ring-track'}),svg('circle',{cx:26,cy:26,r,stroke:strokeColor,'stroke-dasharray':(pct*c).toFixed(1)+' '+c.toFixed(1),transform:'rotate(-90 26 26)',class:'kpi-ring-fill'}));
    return s;
  }

  async function drillCountry(code,label){
    selectedCountry={code,label:label||code};
    countryLogs={loading:true};
    render();
    try{
      const filters=geo?.body?.filters||{start:new Date(Date.now()-layout.period*60000).toISOString(),end:new Date().toISOString()};
      const reply=await request('/api/dashboard-data/geo?'+new URLSearchParams({...filters,country:code}));
      countryLogs={rows:Array.isArray(reply.rows)?reply.rows:[]};
    }catch(e){countryLogs={error:e.message};}
    render();
  }

  function renderThreatMapCard(){
    const box=node('section',undefined,'dash-widget soc-map-widget');
    box.dataset.widget='geo-map';
    const heading=node('h2');
    const titleWrap=node('span',undefined,'dash-heading-title');
    if(window.CloudSOCVisuals?.icon)titleWrap.append(window.CloudSOCVisuals.icon('Globe',16));
    titleWrap.append(document.createTextNode('글로벌 관측 접속 위협 지도'));
    heading.append(titleWrap,link('통합 로그','logs.html'));
    box.append(heading);

    if(!geo){box.append(node('p','지리정보 데이터를 조회하는 중입니다.','dash-empty'));return box;}
    if(geo.error){
      box.append(node('p',geo.status===403?'위치 집계 조회 권한이 없습니다.':'위치 집계를 조회하지 못했습니다. 연결과 GeoIP 설정을 확인하세요.','dash-empty'));
      return box;
    }
    const g=geo.body||{};
    const stateMsgs={
      configuration_required:'공인 IP 위치를 표시하려면 서버에 Country 위치 DB를 연결해 주세요.',
      dependency_required:'서버의 위치 조회 구성 요소를 설치해 주세요.',
      database_stale:'위치 자료의 갱신이 필요합니다.',
      internal_only:'현재 조회 범위에는 위치를 추정할 수 없는 내부 주소만 관측되었습니다.',
      no_access_data:'선택 기간에 위치 집계 대상 웹 접근이 없습니다.'
    };
    const metaBar=node('div',undefined,'soc-map-meta');
    metaBar.append(
      node('span','전체 '+(numeric(g.total)?g.total.toLocaleString('ko-KR'):'미확인')+'건'),
      node('span','위치 확인 '+(numeric(g.located)?g.located.toLocaleString('ko-KR'):'미확인')+'건'+(typeof g.coverage_percent==='number'?' ('+g.coverage_percent+'%)':'')),
      node('span','내부 주소 '+(numeric(g.internal)?g.internal.toLocaleString('ko-KR'):'미확인')+'건')
    );
    box.append(metaBar);
    if(stateMsgs[g.state])box.append(node('p',stateMsgs[g.state],'dash-subtitle'));

    const mapCanvas=node('div',undefined,'soc-world-map-box');
    mapCanvas.dataset.liveKey='world-map';
    mapCanvas.setAttribute('data-live-preserve','canvas');
    mapCanvas.setAttribute('role','img');
    mapCanvas.setAttribute('aria-label','실제 관측 국가별 접속 분포 지도');
    box.append(mapCanvas);
    if(window.CloudSOCVisuals?.renderWorldMap&&window.echarts){
      pendingVisuals.push({key:'world-map',run:el=>window.CloudSOCVisuals.renderWorldMap(el,g,{onSelectCountry:drillCountry})});
    }else{
      mapCanvas.append(node('p','국가별 관측 목록을 아래에서 확인하세요.','dash-empty'));
    }

    if(Array.isArray(g.countries)&&g.countries.length){
      const chips=node('div',undefined,'soc-country-chips');
      g.countries.slice(0,8).forEach(r=>{
        const b=node('button',r.country+' · '+r.count.toLocaleString('ko-KR')+'건','soc-country-chip'+(selectedCountry?.code===r.country?' active':''));
        b.type='button';
        b.addEventListener('click',()=>drillCountry(r.country,r.country));
        chips.append(b);
      });
      box.append(chips);
    }
    if(selectedCountry){
      const drill=node('div',undefined,'soc-map-drilldown');
      const head=node('div',undefined,'soc-drill-head');
      head.append(node('strong',selectedCountry.label+' ('+selectedCountry.code+') 관측 접속'));
      const closeBtn=node('button','닫기');closeBtn.type='button';closeBtn.addEventListener('click',()=>{selectedCountry=null;countryLogs=null;render();});
      head.append(closeBtn);
      drill.append(head);
      if(countryLogs?.loading)drill.append(node('p','조회 중…','dash-subtitle'));
      else if(countryLogs?.error)drill.append(node('p',countryLogs.error,'dash-subtitle'));
      else if(countryLogs?.rows?.length){
        table(drill,['수신 시각 (KST)','출발지 IP','조회'],countryLogs.rows.slice(0,5).map(r=>[time(r.received_at),r.source_ip||r.interpretation?.fields?.source_ip||'미관측',link('로그 보기','logs.html')]));
      }else drill.append(node('p','해당 국가의 최근 상세 기록이 없습니다.','dash-subtitle'));
      box.append(drill);
    }
    box.append(node('p','Natural Earth 경계 기반 · 실제 관측된 위치만 표시하며 미확인·내부 주소는 추정하지 않습니다.','dash-subtitle'));
    return box;
  }

  function renderLiveEventsFeed(sections){
    const box=node('section',undefined,'dash-widget soc-events-widget');
    box.dataset.widget='live-events';
    const heading=node('h2');
    const titleWrap=node('span',undefined,'dash-heading-title');
    if(window.CloudSOCVisuals?.icon)titleWrap.append(window.CloudSOCVisuals.icon('ShieldAlert',16));
    titleWrap.append(document.createTextNode('실시간 탐지 이벤트'));
    heading.append(titleWrap,link('관제 상세','operations.html'));
    box.append(heading);
    const a=sections.alerts;
    if(a?.state!=='ok'||!Array.isArray(a.rows)){unavailable(box,a);return box;}
    if(!a.rows.length){box.append(node('p','조회 기간에 저장된 경보가 0건입니다.','dash-empty'));return box;}
    const list=node('div',undefined,'soc-event-list');
    a.rows.slice(0,5).forEach(r=>{
      const card=node('article',undefined,'soc-event-row');
      card.dataset.liveKey='ev-'+r.id;
      const sev=['critical','high','medium','low'].includes(r.risk_level)?r.risk_level:['critical','high','medium','low'].includes(r.severity)?r.severity:'unknown';
      card.dataset.severity=sev;
      const body=node('div',undefined,'soc-event-body');
      const top=node('div',undefined,'soc-event-top');
      top.append(
        node('span',({critical:'긴급',high:'높음',medium:'중간',low:'낮음',unassessed:'미평가'}[r.risk_level]||'미기록'),'dash-severity '+(['critical','high','medium','low'].includes(r.risk_level)?r.risk_level:'')),
        node('span',r.rule||'규칙 미기록','soc-event-rule')
      );
      body.append(
        top,
        node('strong',(r.historical_review===true?'과거 로그 재평가 · ':'')+(r.title||r.rule||'미기록')),
        node('p',(r.service||'대상 미관측')+' · '+(r.source_ip?'IP '+r.source_ip:'IP 미관측')+' · '+time(r.timestamp),'dash-subtitle')
      );
      const action=link('조사','workbench.html?'+new URLSearchParams({alert:r.id,return_page:personal?'dashboard.html':'index.html'}),'button-link primary-button soc-event-btn');
      card.append(body,action);
      list.append(card);
    });
    box.append(list);
    return box;
  }

  function render() {
    pendingVisuals=[];
    const fragment=document.createDocumentFragment();
    if(personal)$('dashboard-title').textContent=layout.name;
    const sections=data?.sections||{},pipeline=sections.pipeline||{},coverage=pipeline.coverage?.state||'unknown';
    const initialWarnings={initial_notice_failed:'초기 탐지 통지 처리에 실패했습니다.',initial_notice_reconciliation_required:'초기 통지와 최종 근거의 연결을 다시 확인해야 합니다.',initial_notice_pending:'초기 통지의 조회·전달 또는 최종 연결이 아직 완료되지 않았습니다.',initial_notice_unconfirmed:'초기 통지 상태를 확인하지 못했습니다.'};
    const reason=pipeline.coverage?.reason;
    let message=coverage==='warning'&&Object.hasOwn(initialWarnings,reason)?initialWarnings[reason]:({blocked:'새 로그 분석이 중단됐습니다.',delayed:'새 로그 분석이 지연되고 있습니다.',catching_up:'대기 로그를 분석하고 있습니다.',warning:'일부 로그의 위험 평가가 완료되지 않았습니다.',not_started:'위험 분석이 아직 시작되지 않았습니다.'}[coverage]||'분석 범위를 확인하지 못했습니다.');
    const processing=window.CloudSOCProcessing?.view(pipeline);
    for(const [id,key] of [['dashboard-realtime','realtime'],['dashboard-backlog','historical']]){const box=$(id);if(box){box.hidden=!processing;box.textContent=processing?.[key]||'';}}
    const pill=$('soc-pipeline-pill');
    if(pill){
      const pillLabels={observed:'정상 분석 중',delayed:'분석 지연',catching_up:'대기 로그 분석 중',warning:'일부 평가 확인 필요',blocked:'분석 중단',not_started:'분석 미시작',unknown:'상태 확인 불가'};
      pill.textContent=pillLabels[coverage]||'상태 확인 불가';
      pill.dataset.tone=coverage==='observed'?'ok':coverage==='blocked'?'critical':'attention';
      pill.className='soc-badge '+(coverage==='observed'?'key-state active':coverage==='blocked'?'dash-severity critical':'activity-badge delayed');
    }
    if(processing&&['observed','warning'].includes(processing.state)&&coverage==='delayed')message='과거 로그 분석이 지연되고 있습니다.';
    if(reason==='retrospective_failed')message='늦게 도착한 과거 로그의 재평가가 중단됐습니다.';
    const warning=$('dashboard-coverage');warning.hidden=!data||coverage==='observed';warning.dataset.state=coverage;warning.textContent=message+' 경보 0건이 안전을 뜻하지 않습니다.';

    for(const widget of layout.widgets.filter(w=>ids.includes(w.id))){
      const box=node('section',undefined,'dash-widget'+(widget.size==='wide'?' wide':''));box.dataset.widget=widget.id;
      const heading=node('h2');
      const iconNames={overview:'Gauge',intake:'Activity',trend:'TrendingUp',severity:'PieChart',alerts:'Bell',cases:'Briefcase'};
      const titleWrap=node('span',undefined,'dash-heading-title');
      if(window.CloudSOCVisuals?.icon)titleWrap.append(window.CloudSOCVisuals.icon(iconNames[widget.id]||'BarChart3',16));
      titleWrap.append(document.createTextNode(titles[widget.id]));
      heading.append(titleWrap);
      if(widget.id==='alerts')heading.append(link('관제 상세','operations.html'));
      if(widget.id==='cases')heading.append(link('전체 사건','cases.html'));
      if(widget.id==='intake')heading.append(link('통합 로그','logs.html'));
      box.append(heading);

      if(widget.id==='overview') {
        const group=node('div',undefined,'dash-overview soc-kpi-row');
        const agentRows=Array.isArray(agents?.body?.agents)?agents.body.agents:null;
        const recentAgents=agentRows?agentRows.filter(a=>a.status==='recent').length:null;
        const alertCount=sections.alerts?.state==='ok'&&numeric(sections.alerts.count)?sections.alerts.count:null;
        const highCount=sections.alerts?.state==='ok'&&Array.isArray(sections.alerts.rows)?sections.alerts.rows.filter(r=>['critical','high'].includes(r.risk_level||r.severity)).length:null;
        const openCases=numeric(cases?.counts?.total)?cases.counts.total:null;
        const investigatingCases=numeric(cases?.counts?.investigating)?cases.counts.investigating:null;
        const intakeCount=sections.intake?.state==='ok'&&numeric(sections.intake.count)?sections.intake.count:null;

        const kpiDefs=[
          {title:'수집 에이전트',value:agentRows&&agents?.state!=='role_unverified'&&agents?.state!=='forbidden'?agentRows.length.toLocaleString('ko-KR'):'미확인',sub:agents?.state==='forbidden'||agents?.status===403?'관리자 전용 항목':agents?.state==='role_unverified'?(agents.status===401||agents.status===403?'권한 미확인 · 인증 상태 확인 필요':'권한 미확인 · 역할 조회 실패'):agents?.state==='api_error'?(agentRows?`최근 수신 ${recentAgents}대 · API 갱신 실패`+(agents.status?` (${agents.status})`:''):'수신 현황 API 장애'+(agents.status?` (${agents.status})`:'')):recentAgents!=null?`최근 수신 ${recentAgents}대 · 전체 ${agentRows.length}대`:'수신 현황에서 확인',ratio:agentRows&&agentRows.length&&agents?.state!=='role_unverified'&&agents?.state!=='forbidden'?recentAgents/agentRows.length:0,color:'#3b82f6',icon:'Monitor',href:'agent-status.html',cls:''},
          {title:'저장된 경보',value:count(sections.alerts),sub:highCount!=null?`긴급·높음 표본 ${highCount}건 · 선택 기간`:'선택한 조회 기간',ratio:alertCount?Math.min(1,(highCount||1)/Math.max(1,alertCount)):0,color:'#f43f5e',icon:'ShieldAlert',href:'operations.html',cls:'alert'},
          {title:'진행 중 사건',value:casesError?.status===401||casesError?.status===403?'미확인':openCases!=null?openCases.toLocaleString('ko-KR'):'미확인',sub:casesError?.status===401?'세션 만료 · 재로그인 필요':casesError?.status===403?'사건 조회 권한 없음':openCases!=null?(casesError?`이전 조회 유지 · 사건 조회 일시 장애 (${casesError.status||'오류'})`:investigatingCases!=null?`조사 중 ${investigatingCases}건 · 미종결 전체`:'미종결 사건 · 조회 기간과 별도'):casesError?'사건 조회 일시 장애'+(casesError.status?` (${casesError.status})`:''):'미종결 사건 · 조회 기간과 별도',ratio:openCases&&casesError?.status!==401&&casesError?.status!==403?Math.max(0.2,(investigatingCases||0)/openCases):0,color:'#f59e0b',icon:'FolderSearch',href:'cases.html',cls:'warn'},
          {title:'수신 로그',value:count(sections.intake),sub:'서버 수신 시각 기준 · '+(coverage==='observed'?'정상 분석':'상태 확인 필요'),ratio:intakeCount?1:0,color:'#10b981',icon:'Database',href:'logs.html',cls:'ok'}
        ];
        kpiDefs.forEach(item=>{
          const card=node('a',undefined,'dash-kpi soc-kpi-card'+(item.cls?' '+item.cls:''));
          card.href=item.href;
          const left=node('div',undefined,'soc-kpi-text');
          const labelRow=node('p',undefined,'soc-kpi-label');
          if(window.CloudSOCVisuals?.icon)labelRow.append(window.CloudSOCVisuals.icon(item.icon,14));
          labelRow.append(document.createTextNode(item.title));
          left.append(labelRow,node('strong',item.value),node('span',item.sub));
          card.append(left,kpiRingSvg(item.ratio,item.color));
          group.append(card);
        });
        box.append(group);
      }
      if(widget.id==='intake')series(box,sections.intake,'blue','수신 로그','intake');
      if(widget.id==='trend')series(box,sections.alerts,'rose','탐지 경보','trend');
      if(widget.id==='severity'){
        const a=sections.alerts;
        if(a?.state!=='ok'||!Array.isArray(a.rows)){unavailable(box,a);}
        else{
          const severity={critical:'긴급',high:'높음',medium:'중간',low:'낮음',unknown:'미기록'};
          const parts=Object.keys(severity).map(k=>({title:severity[k],count:a.rows.filter(r=>(Object.hasOwn(severity,r.severity)?r.severity:'unknown')===k).length}));
          ring(box,parts,'최근 표시된 '+a.rows.length+'건 기준 · 전체 경보의 분포가 아닙니다.');
        }
      }
      if(widget.id==='alerts'){
        const a=sections.alerts;
        if(a?.state!=='ok'||!Array.isArray(a.rows)){unavailable(box,a);}
        else if(!a.rows.length){box.append(node('p','조회 기간에 저장된 경보가 0건입니다. 탐지 조건을 만족한 로그에서 경보가 생성됩니다.','dash-empty'));}
        else{
          const visible=a.rows.slice(0,expandedAlerts?50:8);
          table(box,['계산 위험 등급','규칙 ID','경보','서비스','조직','발생 구간 시각 (KST)','상태','관측 건수','조사'],visible.map(r=>{
            const badge=node('span',({critical:'긴급',high:'높음',medium:'중간',low:'낮음',unassessed:'미평가'}[r.risk_level]||'미기록'),'dash-severity '+(['critical','high','medium','low'].includes(r.risk_level)?r.risk_level:''));
            return[badge,r.rule||'미기록',(r.historical_review===true?'과거 로그 재평가 · ':'')+(r.title||r.rule||'미기록'),r.service||'미관측',r.organization||'미관측',time(r.timestamp),r.status==='stored'?'저장됨':'미기록',numeric(r.event_count)?r.event_count:'미기록',link('근거 보기','workbench.html?'+new URLSearchParams({alert:r.id,return_page:personal?'dashboard.html':'index.html'}))];
          }));
          box.append(node('p','최신 '+visible.length+'건 표시 · 최대 50건까지 조회합니다.','dash-subtitle'));
          if(a.rows.length>8){
            const more=node('button',expandedAlerts?'목록 접기':'경보 목록 펼치기');more.type='button';more.setAttribute('aria-expanded',String(expandedAlerts));
            more.addEventListener('click',()=>{expandedAlerts=!expandedAlerts;render();$('dashboard-grid').querySelector('[data-widget="alerts"] button').focus();});
            box.append(more);
          }
        }
      }
      if(widget.id==='cases'){
        if(casesError?.status===401)box.append(node('p','세션이 만료되어 사건 목록을 비웠습니다. 다시 로그인해 주세요.','dash-empty'));
        else if(casesError?.status===403)box.append(node('p','사건 목록 조회 권한이 없어 기존 목록을 비웠습니다.','dash-empty'));
        else if(!cases||!Array.isArray(cases.rows)){
          if(casesError)box.append(node('p',`사건 목록을 일시적으로 조회하지 못했습니다 (${casesError.status||'연결 오류'}). 연결 상태를 확인하세요.`,'dash-empty'));
          else unavailable(box);
        }
        else if(!cases.rows.length){
          box.append(node('p','진행 중 사건이 0건입니다. 경보에서 조사를 시작하면 사건을 등록할 수 있습니다.','dash-empty'));
          if(casesError)box.append(node('p',`사건 목록 갱신 실패 (${casesError.status||'연결 오류'}). 이전 조회 내용을 유지합니다.`,'dash-subtitle'));
        }
        else{
          table(box,['우선순위','사건','상태','조사'],cases.rows.slice(0,5).map(c=>{
            const pBadge=node('span',({critical:'긴급',high:'높음',medium:'중간',low:'낮음'}[c.priority]||'미기록'),'dash-severity '+(['critical','high','medium','low'].includes(c.priority)?c.priority:''));
            return [pBadge,c.title||'이름 없음',({new:'신규',triage:'초기 분류',investigating:'조사 중',escalated:'이관'}[c.status]||c.status),link('사건 보기','workbench.html?'+new URLSearchParams({case:c.id}))];
          }));
          if(casesError)box.append(node('p',`사건 목록을 일시적으로 조회하지 못했습니다 (${casesError.status||'연결 오류'}). 이전 조회 내용을 유지합니다.`,'dash-subtitle'));
        }
      }
      fragment.append(box);
      if(!personal&&widget.id==='overview'){
        fragment.append(renderThreatMapCard(),renderLiveEventsFeed(sections));
      }
    }
    if(!layout.widgets.some(w=>ids.includes(w.id)))fragment.append(node('p','위젯을 1개 이상 선택하세요.','dash-empty'));
    const gridEl=$('dashboard-grid');
    window.CloudSOCLive.children(gridEl,fragment.childNodes);
    for(const task of pendingVisuals){
      const el=gridEl.querySelector?.('[data-live-key="'+task.key+'"]');
      if(el&&el.isConnected)task.run(el);
    }
    if(freshAlertIds.size&&window.CloudSOCLive?.highlightNew){
      for(const id of freshAlertIds){
        const evEl=gridEl.querySelector?.('[data-live-key="ev-'+id+'"]');
        if(evEl)window.CloudSOCLive.highlightNew(evEl);
      }
      freshAlertIds=new Set();
    }
  }
  const pending=window.CloudSOCLive.notice($('dashboard-updated').parentElement,'새 경보');
  let displayedAlerts=null,displayedCases=null,casesEpoch=0;
  function revokeCasesAccess(status){
    cases=null;displayedCases=null;
    casesError={state:status===401?'unauthorized':'forbidden',status};
    casesEpoch++;pending.clear();
  }
  function reflect(next,nextCases,nextCasesError,nextGeo,nextAgents,manual){
    const fresh=next.sections.alerts;
    const incoming=fresh?.state==='ok'?(fresh.rows||[]).filter(r=>!(displayedAlerts?.rows||[]).some(old=>old.id===r.id)):[];
    const casesAuthRevoked=nextCasesError&&(nextCasesError.status===401||nextCasesError.status===403);
    if(casesAuthRevoked){
      revokeCasesAccess(nextCasesError.status);
    }else{
      casesError=nextCasesError||null;
    }
    if(manual||!displayedAlerts){
      displayedAlerts=copy(fresh);displayedCases=casesAuthRevoked?null:nextCases;pending.clear();
      freshAlertIds=alertTracker?alertTracker.diff((fresh?.rows||[]).map(r=>r.id)):new Set();
    }
    else if(incoming.length||(!casesAuthRevoked&&JSON.stringify(nextCases)!==JSON.stringify(displayedCases))){
      const offeredEpoch=casesEpoch;
      const offeredCases=casesAuthRevoked||!nextCases?null:copy(nextCases);
      pending.offer(incoming.length,()=>{
        displayedAlerts=copy(fresh);
        if(offeredEpoch===casesEpoch&&!(casesError&&(casesError.status===401||casesError.status===403)))displayedCases=offeredCases;
        data.sections.alerts.rows=displayedAlerts?.rows||[];cases=displayedCases;
        freshAlertIds=alertTracker?alertTracker.diff((fresh?.rows||[]).map(r=>r.id)):new Set();
        render();
      });
    }
    data=next;cases=displayedCases;
    if(nextGeo){
      if(nextGeo.status===401||nextGeo.status===403){selectedCountry=null;countryLogs=null;}
      geo=nextGeo;
    }
    if(nextAgents)agents=nextAgents;
    // Counts/charts are current; the reading list remains fixed until explicitly accepted.
    if(displayedAlerts&&fresh?.state==='ok')data.sections.alerts={...fresh,rows:displayedAlerts.rows};
    render();
  }
  async function resolveAgentsAccess(signal){
    if(agentsAccess==='admin'||agentsAccess==='denied')return {state:agentsAccess,status:200};
    try{
      const me=await request('/api/auth/me',{signal});
      if(me&&typeof me.role==='string'){
        agentsAccess=me.role==='admin'?'admin':'denied';
        return {state:agentsAccess,status:200};
      }
      agentsAccess=null;
      return {state:'unverified',status:200};
    }catch(error){
      agentsAccess=null;
      return {state:'unverified',status:Number(error?.status)||0};
    }
  }
  const live=window.CloudSOCLive.create({host:$('dashboard-updated').parentElement,interval:window.CloudSOCLive?.intervals?.kpi||5000,enabled:()=>!editing,
    load:async(signal,{manual})=>{
      const end=new Date(),start=new Date(end-layout.period*60000),qs=new URLSearchParams({start:start.toISOString(),end:end.toISOString()});
      let canReadAgents=false,roleCheck=null;
      if(!personal){
        if(manual||!agents||agents.state==='role_unverified'||(Date.now()-lastAgentsAt)>=9500){
          roleCheck=await resolveAgentsAccess(signal);
          canReadAgents=roleCheck.state==='admin';
        }else{
          canReadAgents=agentsAccess==='admin';
        }
      }
      const requests=[
        request('/api/operations?'+qs,{signal}),
        request('/api/cases?status=open&sort=priority&page=1',{signal}),
      ];
      if(!personal){
        requests.push(request('/api/dashboard-data/geo?'+qs,{signal}));
        if(canReadAgents)requests.push(request('/api/agents/status',{signal}));
      }
      const result=await Promise.allSettled(requests);
      const casesAuthStatus=result[1].status==='rejected'&&(result[1].reason?.status===401||result[1].reason?.status===403)?result[1].reason.status:0;
      if(casesAuthStatus)revokeCasesAccess(casesAuthStatus);
      if(result[0].status!=='fulfilled'||!result[0].value?.sections){
        const reason=result[0].reason;
        if(casesAuthStatus&&data&&reason?.status!==401&&reason?.status!==403)render();
        const err=new Error(reason?.status===401?'세션이 만료되었습니다.':reason?.status===403?'관제 조회 권한이 없습니다.':'관제 데이터를 조회하지 못했습니다. 마지막 조회 내용을 표시합니다.');
        err.status=reason?.status||0;
        if(window.CloudSOCLive?.isOfflineError?.(reason))err.offline=true;
        throw err;
      }
      const next=result[0].value;
      for(const key of Object.keys(next.sections))if(next.sections[key]?.state==='unavailable'&&data?.sections[key]?.state==='ok'){
        if(casesAuthStatus&&data)render();
        throw new Error('일부 데이터를 조회하지 못했습니다. 마지막 조회 내용을 표시합니다.');
      }
      const nextGeo=result[2]?(result[2].status==='fulfilled'?{body:result[2].value}:{error:result[2].reason?.message||'조회 실패',status:result[2].reason?.status||0}):null;
      let nextAgents=null;
      if(!personal){
        if(roleCheck?.state==='denied'||(!canReadAgents&&agentsAccess==='denied')){
          nextAgents={state:'forbidden',status:403,error:'관리자 전용'};
        }else if(roleCheck?.state==='unverified'){
          nextAgents={state:'role_unverified',status:roleCheck.status,error:'권한 미확인'};
        }else if(result[3]){
          if(result[3].status==='fulfilled'){lastAgentsAt=Date.now();nextAgents={state:'ok',status:200,body:result[3].value};}
          else{
            const st=result[3].reason?.status||0;
            if(st===403){agentsAccess='denied';nextAgents={state:'forbidden',status:403,error:'관리자 전용'};}
            else if(st===401){agentsAccess=null;nextAgents={state:'role_unverified',status:401,error:'세션 만료'};}
            else{nextAgents={state:'api_error',status:st,error:result[3].reason?.message||'조회 실패',body:agents?.body||null};}
          }
        }
      }
      let nextCases=null,nextCasesError=null;
      if(casesAuthStatus){nextCases=null;nextCasesError=casesError;}
      else if(result[1].status==='fulfilled'){nextCases=result[1].value;}
      else{
        const st=result[1].reason?.status||0;
        nextCases=cases;nextCasesError={state:'unavailable',status:st};
      }
      return {next,nextCases,nextCasesError,nextGeo,nextAgents};
    },
    apply:({next,nextCases,nextCasesError,nextGeo,nextAgents},{manual})=>{
      reflect(next,nextCases,nextCasesError,nextGeo,nextAgents,manual);
      $('dashboard-error').hidden=true;
      $('dashboard-updated').textContent='조회 시각: '+time(new Date().toISOString());
      return {empty:(next.sections.alerts?.count||0)===0&&(next.sections.intake?.count||0)===0};
    },
    onAuthLoss:status=>{
      data=null;cases=null;casesError=null;casesEpoch++;geo=null;agents=null;agentsAccess=null;lastAgentsAt=0;displayedAlerts=null;displayedCases=null;selectedCountry=null;countryLogs=null;pending.clear();alertTracker?.reset();
      $('dashboard-grid').replaceChildren(node('p',status===401?'세션이 만료되어 이전 조직 데이터를 보호하기 위해 화면을 초기화했습니다. 다시 로그인해 주세요.':'조회 권한이 없습니다.','dash-empty'));
      $('dashboard-error').hidden=false;$('dashboard-error').textContent=status===401?'세션이 만료되었습니다.':'조회 권한이 없습니다.';
    },
    onError:error=>{$('dashboard-error').hidden=false;$('dashboard-error').textContent=error.message;}});
  function refresh(){pending.clear();return live.refresh(true);}
  function draftLayout() {return{name:$('dashboard-name').value,theme:window.CloudSOCTheme?.get()||layout.theme,period:Number($('dashboard-period').value),widgets:draft.filter(w=>w.enabled).map(({id,size})=>({id,size}))};}
  function editor() {$('dashboard-widget-options').replaceChildren();draft.forEach((w,i)=>{const row=node('li'),label=node('label'),check=node('input');check.type='checkbox';check.checked=w.enabled;check.setAttribute('aria-label',titles[w.id]+' 표시');check.addEventListener('change',()=>{w.enabled=check.checked;layout=draftLayout();render();});label.append(check,document.createTextNode(titles[w.id]));const size=node('select');size.setAttribute('aria-label',titles[w.id]+' 크기');for(const[value,title]of[['normal','기본 너비'],['wide','전체 너비']]){const option=node('option',title);option.value=value;size.append(option);}size.value=w.size;size.addEventListener('change',()=>{w.size=size.value;layout=draftLayout();render();});row.append(label,size);for(const[delta,title]of[[-1,'위로'],[1,'아래로']]){const b=node('button',title);b.type='button';b.disabled=i+delta<0||i+delta>=draft.length;b.setAttribute('aria-label',titles[w.id]+' '+title);b.addEventListener('click',()=>{[draft[i],draft[i+delta]]=[draft[i+delta],draft[i]];layout=draftLayout();editor();render();});row.append(b);}$('dashboard-widget-options').append(row);});}
  function begin() {editing=true;$('dashboard-editor').hidden=false;$('dashboard-name').value=layout.name;draft=[...layout.widgets.filter(w=>ids.includes(w.id)).map(w=>({...w,enabled:true})),...ids.filter(id=>!layout.widgets.some(w=>w.id===id)).map(id=>({id,size:'normal',enabled:false}))];editor();$('dashboard-name').focus();}
  function cancel() {editing=false;$('dashboard-editor').hidden=true;layout=copy(saved.layout);controls();render();refresh();}
  function controls() {$('dashboard-period').value=String(layout.period);layout.theme=window.CloudSOCTheme?.get()||layout.theme;}
  $('dashboard-refresh').addEventListener('click',refresh);
  $('dashboard-period').addEventListener('change',()=>{live.cancel();data=null;cases=null;casesError=null;casesEpoch++;geo=null;selectedCountry=null;countryLogs=null;displayedAlerts=null;displayedCases=null;pending.clear();layout.period=Number($('dashboard-period').value);if(personal&&!editing)begin();refresh();});
  window.addEventListener('cloud-soc-themechange',event=>{layout.theme=event.detail.theme;});
  $('dashboard-edit').addEventListener('click',begin);$('dashboard-cancel').addEventListener('click',cancel);
  $('dashboard-reset').addEventListener('click',()=>{layout=defaults();controls();begin();render();});
  $('dashboard-save').addEventListener('click',async()=>{layout=draftLayout();if(!validLayout(layout)){$('dashboard-save-state').textContent='이름과 선택한 위젯을 확인하세요.';return;}const controlsToLock=[...$('dashboard-editor').querySelectorAll('button,input,select'),$('dashboard-period'),$('dashboard-edit')];controlsToLock.forEach(c=>c.disabled=true);try{const result=await request('/api/dashboard',{method:'POST',headers:{'Content-Type':'application/json','X-Cloud-SOC':'portal'},body:JSON.stringify({revision:saved.revision,layout})});if(!validLayout(result.layout)||!numeric(result.revision))throw new Error('저장 응답을 확인하세요.');saved=copy(result);layout=copy(result.layout);editing=false;$('dashboard-editor').hidden=true;$('dashboard-updated').textContent='구성을 저장했습니다.';render();}catch(e){$('dashboard-save-state').textContent=e.message;if(e.status===409){const reload=node('button','서버 구성 불러오기 · 편집 취소');reload.type='button';reload.addEventListener('click',async()=>{try{const r=await request('/api/dashboard');if(!validLayout(r.layout)||!numeric(r.revision))throw new Error('설정 형식을 확인하세요.');saved=r;cancel();}catch(error){$('dashboard-save-state').textContent=error.message;}});$('dashboard-save-state').append(reload);}}finally{controlsToLock.forEach(c=>c.disabled=false);if(editing)editor();}});
  (async()=>{if(personal){$('personal-link').hidden=true;try{const r=await request('/api/dashboard');if(!validLayout(r.layout)||!numeric(r.revision))throw new Error('저장된 구성 형식을 확인하세요.');saved=r;layout=copy(r.layout);window.CloudSOCTheme?.adopt(layout.theme);ready=true;$('dashboard-edit').hidden=false;}catch(e){$('dashboard-error').textContent='내 구성을 불러오지 못했습니다. '+e.message;$('dashboard-error').hidden=false;return;}}controls();if(ready)refresh();})();
})();
