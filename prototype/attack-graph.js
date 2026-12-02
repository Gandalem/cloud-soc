/* Grounded Attack Path Graph (Cytoscape.js), Chronological Event Timeline & MITRE ATT&CK Matrix.
 * Displays ONLY real observed entities, explicit evidence relations vs context relations, and grounded MITRE mappings. */
(() => {
  'use strict';

  const SEVERITY_LABELS = { critical: '긴급', high: '높음', medium: '중간', low: '낮음', unassessed: '미평가' };
  const STAGE_NAMES = {
    ssh_failures: 'SSH 인증 실패',
    ssh_success: 'SSH 인증 성공',
    sudo_root_metadata: 'root 대상 PAM sudo 세션 기록',
    high_privilege_policy_attachment: '고권한 정책 연결',
    trail_stop_or_delete: 'Trail 중지·삭제',
  };

  const fmtTime = value =>
    typeof value === 'string' && Number.isFinite(Date.parse(value))
      ? new Date(value).toLocaleString('ko-KR', { timeZone: 'Asia/Seoul', hour12: false })
      : '시각 미기록';

  function nodeEl(tag, text, cls) {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = String(text);
    if (cls) el.className = cls;
    return el;
  }

  /* Pure deterministic graph builder from real alert details & verified evidence. */
  function buildGraphModel(alertDetails, evidenceItems = []) {
    const nodes = new Map();
    const edges = new Map();
    const timeline = [];
    const mitreMap = new Map();
    let hasSessionLimitation = false;

    function addNode(id, data) {
      if (!id) return;
      const existing = nodes.get(id);
      if (existing) {
        existing.count = (existing.count || 1) + (data.count || 0);
        if (data.alertIds) {
          for (const aid of data.alertIds) existing.alertIds.add(aid);
        }
        return;
      }
      nodes.set(id, {
        id,
        label: data.label,
        sublabel: data.sublabel || '',
        kind: data.kind,
        severity: data.severity || 'neutral',
        rank: data.rank ?? 0,
        count: data.count || 1,
        meta: data.meta || {},
        alertIds: new Set(data.alertIds || []),
      });
    }

    function addEdge(source, target, label, relation = 'observed') {
      if (!source || !target || source === target) return;
      const key = `${source}->${target}:${relation}`;
      if (edges.has(key)) return;
      edges.set(key, { id: key, source, target, label, relation });
    }

    for (const detail of alertDetails || []) {
      const alert = detail?.alert || {};
      const alertId = alert.id || detail?.id || '';
      if (!alertId) continue;

      const sev = ['critical', 'high', 'medium', 'low'].includes(alert.risk_level)
        ? alert.risk_level
        : ['critical', 'high', 'medium', 'low'].includes(alert.severity)
          ? alert.severity
          : 'neutral';

      const alertNodeId = 'alert:' + alertId;
      const eventCount = Number.isSafeInteger(detail?.condition?.event_count)
        ? detail.condition.event_count
        : Number.isSafeInteger(alert.event_count) ? alert.event_count : null;

      addNode(alertNodeId, {
        label: alert.title || alert.rule || '탐지 경보',
        sublabel: (alert.rule ? alert.rule + ' · ' : '') + (eventCount != null ? `${eventCount}건 관측` : '경보'),
        kind: 'alert',
        severity: sev,
        rank: 4,
        meta: {
          유형: '탐지 경보',
          규칙: alert.rule || '미기록',
          위험등급: SEVERITY_LABELS[sev] || '미기록',
          조직: alert.organization || '미기록',
          관측건수: eventCount != null ? `${eventCount}건` : '미기록',
          시각: fmtTime(alert.timestamp),
        },
        alertIds: [alertId],
      });

      const limits = Array.isArray(detail?.assessment?.limitations) ? detail.assessment.limitations : [];
      const uncertainSession = limits.includes('host_user_time_context_only_not_same_session');
      if (uncertainSession) hasSessionLimitation = true;

      let prevId = null;
      if (alert.source_ip) {
        const ipId = 'ip:' + alert.source_ip;
        addNode(ipId, {
          label: alert.source_ip,
          sublabel: '출발지 IP',
          kind: 'source_ip',
          severity: sev === 'critical' || sev === 'high' ? sev : 'medium',
          rank: 0,
          meta: { 유형: '출발지 IP', IP주소: alert.source_ip, 조직: alert.organization || '미기록' },
          alertIds: [alertId],
        });
        prevId = ipId;
      }

      const actorName = alert.user || alert.actor_id;
      if (actorName) {
        const actorId = 'actor:' + actorName;
        addNode(actorId, {
          label: actorName,
          sublabel: '계정 / 주체',
          kind: 'actor',
          severity: 'info',
          rank: 1,
          meta: { 유형: '계정 / 주체', 식별자: actorName, 조직: alert.organization || '미기록' },
          alertIds: [alertId],
        });
        if (prevId) addEdge(prevId, actorId, '인증 / 행위', 'observed');
        prevId = actorId;
      }

      const hostName = alert.host_name || alert.service;
      if (hostName) {
        const hostId = 'host:' + hostName;
        addNode(hostId, {
          label: hostName,
          sublabel: '호스트 / 서비스',
          kind: 'host',
          severity: 'info',
          rank: 2,
          meta: { 유형: '호스트 / 서비스', 이름: hostName, 조직: alert.organization || '미기록' },
          alertIds: [alertId],
        });
        if (prevId) addEdge(prevId, hostId, uncertainSession ? '동일 문맥(세션 미확정)' : '접근 / 대상', uncertainSession ? 'inferred' : 'observed');
        prevId = hostId;
      }

      const resourceName = alert.cloud_resource || alert.site_id;
      if (resourceName && resourceName !== hostName) {
        const resId = 'resource:' + resourceName;
        addNode(resId, {
          label: resourceName,
          sublabel: alert.site_id ? '웹 사이트' : '리소스',
          kind: 'resource',
          severity: 'info',
          rank: 3,
          meta: { 유형: alert.site_id ? '웹 사이트' : '대상 리소스', 식별자: resourceName, 조직: alert.organization || '미기록' },
          alertIds: [alertId],
        });
        if (prevId) addEdge(prevId, resId, '대상 리소스', 'observed');
        prevId = resId;
      }

      if (prevId) {
        addEdge(prevId, alertNodeId, '탐지 근거', 'observed');
      }

      // Timeline entry for the alert
      timeline.push({
        time: alert.timestamp || '',
        sortKey: Number.isFinite(Date.parse(alert.timestamp)) ? Date.parse(alert.timestamp) : 0,
        title: alert.title || alert.rule || '탐지 경보',
        detail: [alert.rule, alert.source_ip ? `출발지 ${alert.source_ip}` : null, hostName ? `대상 ${hostName}` : null, eventCount != null ? `${eventCount}건` : null].filter(Boolean).join(' · '),
        severity: sev,
        kind: 'alert',
        relation: 'observed',
      });

      // Timeline entries for observed assessment stages (if present)
      if (Array.isArray(detail?.assessment?.stages)) {
        for (const stage of detail.assessment.stages) {
          if (!stage || !Number.isSafeInteger(stage.count)) continue;
          timeline.push({
            time: alert.timestamp || '',
            sortKey: (Number.isFinite(Date.parse(alert.timestamp)) ? Date.parse(alert.timestamp) : 0) - 1,
            title: STAGE_NAMES[stage.name] || stage.name || '관측 단계',
            detail: `관측 ${stage.count.toLocaleString('ko-KR')}건` + (uncertainSession ? ' · 동일 세션 미확정' : ''),
            severity: sev === 'critical' ? 'high' : 'medium',
            kind: 'stage',
            relation: uncertainSession ? 'inferred' : 'observed',
          });
        }
      }

      // Grounded MITRE ATT&CK extraction (ONLY what server returned in detail.mitre)
      const mitre = detail?.mitre;
      if (mitre && typeof mitre === 'object') {
        const tactics = Array.isArray(mitre.tactics) ? mitre.tactics : [];
        const techniques = Array.isArray(mitre.techniques) ? mitre.techniques : [];
        for (const t of tactics) {
          const name = typeof t === 'string' ? t : t?.name || t?.id;
          if (name && !mitreMap.has(name)) mitreMap.set(name, []);
        }
        for (const tech of techniques) {
          const tid = typeof tech === 'string' ? tech : tech?.id || '';
          const tname = typeof tech === 'string' ? tech : tech?.name || tid;
          const tactic = (typeof tech === 'object' && tech?.tactic) || tactics[0] || 'Mapped Technique';
          if (!mitreMap.has(tactic)) mitreMap.set(tactic, []);
          const list = mitreMap.get(tactic);
          if (!list.some(item => item.id === tid && item.name === tname)) {
            list.push({ id: tid, name: tname, rule: alert.rule || '' });
          }
        }
        if (!tactics.length && !techniques.length && (mitre.tactic || mitre.technique || mitre.technique_id)) {
          const tactic = mitre.tactic || 'Mapped Technique';
          if (!mitreMap.has(tactic)) mitreMap.set(tactic, []);
          mitreMap.get(tactic).push({ id: mitre.technique_id || '', name: mitre.technique || mitre.technique_id || '기법 기록', rule: alert.rule || '' });
        }
      }
    }

    // Integrate explicitly loaded verified evidence events into nodes & timeline
    for (const ev of evidenceItems || []) {
      const item = ev?.evidence || ev;
      if (!item || item.state !== 'exact_reference') continue;
      const alertNodeId = ev.alertId ? 'alert:' + ev.alertId : null;
      const norm = item.normalized_event || {};
      const sec = item.security?.fields || {};
      const meta = item.metadata || {};

      const evIp = norm.source_ip || sec.source_ip || meta.source_ip;
      const evActor = sec.actor || norm.user || meta.user;
      const evTargetUser = sec.target_user || meta.target_user;
      const evHost = norm.host || meta.host_name;

      let prev = null;
      if (evIp) {
        const ipId = 'ip:' + evIp;
        addNode(ipId, { label: evIp, sublabel: '출발지 IP', kind: 'source_ip', severity: 'high', rank: 0, meta: { 유형: '출발지 IP', IP주소: evIp }, alertIds: ev.alertId ? [ev.alertId] : [] });
        prev = ipId;
      }
      if (evActor) {
        const aId = 'actor:' + evActor;
        addNode(aId, { label: evActor, sublabel: '관측 계정', kind: 'actor', severity: 'info', rank: 1, meta: { 유형: '계정 / 주체', 식별자: evActor }, alertIds: ev.alertId ? [ev.alertId] : [] });
        if (prev) addEdge(prev, aId, '증거 관측', 'observed');
        prev = aId;
      }
      if (evTargetUser && evTargetUser !== evActor) {
        const tuId = 'actor:' + evTargetUser;
        addNode(tuId, { label: evTargetUser, sublabel: '대상 계정', kind: 'actor', severity: 'high', rank: 1, meta: { 유형: '대상 계정', 식별자: evTargetUser }, alertIds: ev.alertId ? [ev.alertId] : [] });
        if (prev) addEdge(prev, tuId, '권한/대상', 'observed');
        prev = tuId;
      }
      if (evHost) {
        const hId = 'host:' + evHost;
        addNode(hId, { label: evHost, sublabel: '호스트', kind: 'host', severity: 'info', rank: 2, meta: { 유형: '호스트', 이름: evHost }, alertIds: ev.alertId ? [ev.alertId] : [] });
        if (prev) addEdge(prev, hId, norm.action || '증거 이벤트', 'observed');
        if (alertNodeId && nodes.has(alertNodeId)) addEdge(hId, alertNodeId, '검증된 근거', 'observed');
      }

      timeline.push({
        time: norm.timestamp || '',
        sortKey: Number.isFinite(Date.parse(norm.timestamp)) ? Date.parse(norm.timestamp) : 0,
        title: `근거 이벤트: ${norm.action || sec.action || '관측 기록'}`,
        detail: [evIp ? `IP ${evIp}` : null, evActor ? `계정 ${evActor}` : null, evHost ? `호스트 ${evHost}` : null, norm.outcome ? `결과 ${norm.outcome}` : null].filter(Boolean).join(' · '),
        severity: norm.outcome === 'failure' ? 'medium' : 'low',
        kind: 'evidence',
        relation: 'observed',
      });
    }

    timeline.sort((a, b) => a.sortKey - b.sortKey);

    return {
      nodes: [...nodes.values()].map(n => ({ ...n, alertIds: [...n.alertIds] })),
      edges: [...edges.values()],
      timeline,
      mitre: [...mitreMap.entries()].map(([tactic, techniques]) => ({ tactic, techniques })),
      hasSessionLimitation,
    };
  }

  /* Interactive Cytoscape.js + Timeline + MITRE renderer (incremental diff, preserves zoom/pan/selection) */
  function createController({ graphEl, inspectorEl, timelineEl, mitreEl, searchEl, legendEl, zoomInBtn, zoomOutBtn, fitBtn, relayoutBtn }) {
    let cy = null;
    let currentModel = null;
    let selectedNodeId = null;
    let userViewportModified = false;
    let suppressViewportTrack = false;
    let lastModelSignature = '';
    let lastTimelineSignature = '';
    let lastMitreSignature = '';
    const highlightTimers = new Set();

    function cyStyle() {
      const dark = document.documentElement.dataset.theme === 'dark';
      const colors = {
        bg: dark ? '#0b1325' : '#ffffff',
        text: dark ? '#eaf1fb' : '#0f172a',
        muted: dark ? '#8ba2bf' : '#475569',
        source_ip: dark ? '#f43f5e' : '#dc2626',
        actor: dark ? '#38bdf8' : '#0284c7',
        host: dark ? '#f59e0b' : '#d97706',
        resource: dark ? '#10b981' : '#059669',
        alert: dark ? '#f43f5e' : '#dc2626',
        edgeObserved: dark ? '#60a5fa' : '#2563eb',
        edgeInferred: dark ? '#f59e0b' : '#d97706',
      };
      return [
        {
          selector: 'node',
          style: {
            shape: 'round-rectangle',
            width: 148,
            height: 60,
            'background-color': colors.bg,
            'border-width': 2,
            'border-color': colors.actor,
            label: 'data(displayLabel)',
            color: colors.text,
            'font-size': 11,
            'font-weight': 600,
            'text-valign': 'center',
            'text-halign': 'center',
            'text-wrap': 'wrap',
            'text-max-width': 134,
            'overlay-padding': 6,
          },
        },
        { selector: 'node[kind="source_ip"]', style: { 'border-color': colors.source_ip, 'border-width': 2.5 } },
        { selector: 'node[kind="actor"]', style: { 'border-color': colors.actor } },
        { selector: 'node[kind="host"]', style: { 'border-color': colors.host } },
        { selector: 'node[kind="resource"]', style: { 'border-color': colors.resource } },
        { selector: 'node[kind="alert"]', style: { 'border-color': colors.alert, 'border-width': 2.5 } },
        { selector: 'node[severity="medium"]', style: { 'border-color': '#eab308' } },
        { selector: 'node[severity="low"]', style: { 'border-color': '#38bdf8' } },
        {
          selector: 'node:selected',
          style: {
            'border-width': 3.5,
            'background-color': dark ? '#162745' : '#eff6ff',
          },
        },
        {
          selector: 'node.dimmed',
          style: { opacity: 0.25 },
        },
        {
          selector: 'edge',
          style: {
            width: 2.2,
            'curve-style': 'bezier',
            'target-arrow-shape': 'triangle',
            'target-arrow-color': colors.edgeObserved,
            'line-color': colors.edgeObserved,
            label: 'data(label)',
            color: colors.muted,
            'font-size': 10,
            'text-background-color': dark ? '#080f1e' : '#f8fafc',
            'text-background-opacity': 0.9,
            'text-background-padding': 3,
            'text-rotation': 'autorotate',
          },
        },
        {
          selector: 'edge[relation="inferred"]',
          style: {
            'line-style': 'dashed',
            'line-dash-pattern': [6, 4],
            'line-color': colors.edgeInferred,
            'target-arrow-color': colors.edgeInferred,
          },
        },
        {
          selector: 'edge.dimmed',
          style: { opacity: 0.2 },
        },
      ];
    }

    function showInspector(nodeData) {
      if (!inspectorEl) return;
      inspectorEl.replaceChildren();
      if (!nodeData) {
        inspectorEl.append(nodeEl('p', '그래프에서 노드를 선택하면 관측 정보와 관련 로그 조회 경로가 표시됩니다.', 'graph-inspector-empty'));
        return;
      }
      const header = nodeEl('div', undefined, 'graph-inspector-head');
      header.append(nodeEl('strong', nodeData.label), nodeEl('span', nodeData.sublabel || nodeData.kind, 'soc-badge'));
      inspectorEl.append(header);

      const dl = nodeEl('dl', undefined, 'graph-inspector-dl');
      for (const [k, v] of Object.entries(nodeData.meta || {})) {
        dl.append(nodeEl('dt', k), nodeEl('dd', v));
      }
      inspectorEl.append(dl);

      const actions = nodeEl('div', undefined, 'graph-inspector-actions');
      const logUrl = nodeData.kind === 'source_ip'
        ? 'logs.html?' + new URLSearchParams({ ip: nodeData.label })
        : nodeData.kind === 'host'
          ? 'logs.html?' + new URLSearchParams({ host: nodeData.label })
          : 'logs.html';
      const link = nodeEl('a', '통합 로그에서 관련 기록 확인', 'button-link');
      link.href = logUrl;
      actions.append(link);
      inspectorEl.append(actions);
    }

    function runLayout(preserveViewport = false) {
      if (!cy || !cy.nodes().length) return;
      const savedZoom = preserveViewport ? cy.zoom() : null;
      const savedPan = preserveViewport ? { ...cy.pan() } : null;
      suppressViewportTrack = true;
      try {
        cy.layout({
          name: 'breadthfirst',
          directed: true,
          padding: 28,
          spacingFactor: 1.3,
          animate: false,
          transform: (node, pos) => ({ x: pos.y * 1.45, y: pos.x * 1.1 }),
        }).run();
        if (preserveViewport && savedZoom !== null && savedPan) {
          cy.zoom(savedZoom);
          cy.pan(savedPan);
        } else {
          cy.fit(undefined, 28);
          userViewportModified = false;
        }
      } finally {
        suppressViewportTrack = false;
      }
    }

    function renderTimeline(items) {
      if (!timelineEl) return;
      timelineEl.replaceChildren();
      if (!items.length) {
        timelineEl.append(nodeEl('p', '표시할 관측 이벤트 타임라인이 없습니다.', 'graph-inspector-empty'));
        return;
      }
      const ol = nodeEl('ol', undefined, 'attack-timeline-list');
      for (const item of items) {
        const li = nodeEl('li', undefined, 'attack-timeline-item');
        li.dataset.severity = item.severity || 'neutral';
        li.dataset.relation = item.relation || 'observed';
        const top = nodeEl('div', undefined, 'attack-timeline-top');
        top.append(
          nodeEl('time', fmtTime(item.time)),
          nodeEl('span', item.relation === 'inferred' ? '문맥 추론' : item.kind === 'evidence' ? '검증 근거' : '관측 경보', 'soc-badge')
        );
        li.append(top, nodeEl('strong', item.title), nodeEl('p', item.detail));
        ol.append(li);
      }
      timelineEl.append(ol);
    }

    function renderMitre(groups) {
      if (!mitreEl) return;
      mitreEl.replaceChildren();
      if (!groups.length) {
        mitreEl.append(nodeEl('p', '연결된 경보에 기록된 MITRE ATT&CK 매핑이 없습니다. 근거 없는 기법을 임의로 표시하지 않습니다.', 'graph-inspector-empty'));
        return;
      }
      const grid = nodeEl('div', undefined, 'mitre-tactic-grid');
      for (const group of groups) {
        const col = nodeEl('article', undefined, 'mitre-tactic-col');
        col.append(nodeEl('h3', group.tactic));
        const list = nodeEl('ul', undefined, 'mitre-tech-list');
        for (const tech of group.techniques) {
          const li = nodeEl('li', undefined, 'mitre-tech-chip');
          li.append(
            nodeEl('code', tech.id || 'TECH'),
            nodeEl('span', tech.name)
          );
          list.append(li);
        }
        col.append(list);
        grid.append(col);
      }
      mitreEl.append(grid);
    }

    function applySelection(nodeId) {
      if (!cy) return;
      cy.elements().removeClass('dimmed');
      if (!nodeId) {
        selectedNodeId = null;
        showInspector(null);
        return;
      }
      const target = cy.getElementById(nodeId);
      if (!target || !target.length) {
        selectedNodeId = null;
        return;
      }
      selectedNodeId = nodeId;
      const hood = target.closedNeighborhood();
      cy.elements().difference(hood).addClass('dimmed');
      showInspector(target.data());
    }

    function update(alertDetails, evidenceItems = []) {
      currentModel = buildGraphModel(alertDetails, evidenceItems);
      const timelineSig = JSON.stringify(currentModel.timeline);
      if (timelineSig !== lastTimelineSignature) {
        lastTimelineSignature = timelineSig;
        renderTimeline(currentModel.timeline);
      }
      const mitreSig = JSON.stringify(currentModel.mitre);
      if (mitreSig !== lastMitreSignature) {
        lastMitreSignature = mitreSig;
        renderMitre(currentModel.mitre);
      }

      if (legendEl) {
        legendEl.textContent = currentModel.hasSessionLimitation
          ? '실선: 동일 문서에서 확인된 직접 관계 · 점선: 동일 호스트/계정/시간 문맥 관계(동일 세션 미확정)'
          : '실선: 동일 문서에서 확인된 직접 관계 · 점선: 다중 경보 간 공유 문맥 관계';
      }

      if (!graphEl) return;

      if (!currentModel.nodes.length) {
        if (cy) { try { cy.destroy(); } catch {} cy = null; }
        lastModelSignature = '';
        selectedNodeId = null;
        userViewportModified = false;
        graphEl.replaceChildren();
        graphEl.append(nodeEl('p', '시각화할 관측 엔티티가 없습니다. 경보를 열면 실제 관측된 출발지·계정·호스트 관계가 표시됩니다.', 'graph-inspector-empty'));
        showInspector(null);
        return;
      }

      const nextNodeList = currentModel.nodes.map(n => ({
        ...n,
        displayLabel: n.sublabel ? `${n.sublabel}\n${n.label}` : n.label,
      }));
      const nextSig = JSON.stringify({ n: nextNodeList, e: currentModel.edges });

      if (!window.cytoscape) {
        if (nextSig === lastModelSignature) return;
        lastModelSignature = nextSig;
        graphEl.replaceChildren();
        const fallback = nodeEl('ul', undefined, 'graph-fallback-list');
        for (const n of currentModel.nodes) {
          const li = nodeEl('li');
          const b = nodeEl('button', `${n.sublabel}: ${n.label}`);
          b.type = 'button';
          b.addEventListener('click', () => { selectedNodeId = n.id; showInspector(n); });
          li.append(b);
          fallback.append(li);
        }
        graphEl.append(fallback);
        const keep = selectedNodeId ? currentModel.nodes.find(n => n.id === selectedNodeId) : null;
        showInspector(keep || currentModel.nodes[0]);
        return;
      }

      // Reuse existing Cytoscape instance and diff only added/changed/removed nodes & edges.
      if (cy && cy.container() === graphEl) {
        if (nextSig === lastModelSignature) return;
        lastModelSignature = nextSig;

        const nextNodes = new Map(nextNodeList.map(n => [n.id, n]));
        const nextEdges = new Map(currentModel.edges.map(e => [e.id, e]));
        let topologyChanged = false;
        const newlyAdded = [];

        cy.batch(() => {
          cy.edges().forEach(edge => {
            if (!nextEdges.has(edge.id())) {
              edge.remove();
              topologyChanged = true;
            }
          });
          cy.nodes().forEach(node => {
            if (!nextNodes.has(node.id())) {
              node.remove();
              topologyChanged = true;
            }
          });
          for (const [id, data] of nextNodes.entries()) {
            const existing = cy.getElementById(id);
            if (existing && existing.length) {
              if (JSON.stringify(existing.data()) !== JSON.stringify(data)) {
                existing.data(data);
              }
            } else {
              const added = cy.add({ group: 'nodes', data, classes: 'newly-added' });
              newlyAdded.push(added);
              topologyChanged = true;
            }
          }
          for (const [id, data] of nextEdges.entries()) {
            const existing = cy.getElementById(id);
            if (existing && existing.length) {
              if (JSON.stringify(existing.data()) !== JSON.stringify(data)) {
                existing.data(data);
              }
            } else {
              cy.add({ group: 'edges', data });
              topologyChanged = true;
            }
          }
        });

        if (newlyAdded.length) {
          const timer = setTimeout(() => {
            highlightTimers.delete(timer);
            if (!cy) return;
            for (const el of newlyAdded) {
              try { el.removeClass('newly-added'); } catch {}
            }
          }, 2400);
          highlightTimers.add(timer);
        }

        if (topologyChanged) {
          runLayout(userViewportModified);
        }

        if (selectedNodeId && nextNodes.has(selectedNodeId)) {
          applySelection(selectedNodeId);
        } else if (selectedNodeId && !nextNodes.has(selectedNodeId)) {
          selectedNodeId = null;
          cy.elements().removeClass('dimmed');
          showInspector(null);
        }
        return;
      }

      graphEl.replaceChildren();
      lastModelSignature = nextSig;

      const elements = [
        ...nextNodeList.map(data => ({ data })),
        ...currentModel.edges.map(e => ({ data: e })),
      ];

      cy = window.cytoscape({
        container: graphEl,
        elements,
        style: [
          ...cyStyle(),
          {
            selector: 'node.newly-added',
            style: {
              'border-width': 3.5,
              'border-color': '#38bdf8',
            },
          },
        ],
        minZoom: 0.45,
        maxZoom: 2.2,
      });

      cy.on('zoom pan', () => {
        if (!suppressViewportTrack) userViewportModified = true;
      });

      runLayout(false);

      cy.on('tap', 'node', event => {
        applySelection(event.target.id());
      });

      cy.on('tap', event => {
        if (event.target === cy) {
          applySelection(null);
        }
      });

      const initialNode = currentModel.nodes.find(n => n.kind === 'alert') || currentModel.nodes[0];
      if (initialNode) {
        selectedNodeId = initialNode.id;
        showInspector(initialNode);
      }
    }

    zoomInBtn?.addEventListener('click', () => { if (cy) { userViewportModified = true; cy.zoom({ level: Math.min(2.2, cy.zoom() * 1.25), renderedPosition: { x: graphEl.clientWidth / 2, y: graphEl.clientHeight / 2 } }); } });
    zoomOutBtn?.addEventListener('click', () => { if (cy) { userViewportModified = true; cy.zoom({ level: Math.max(0.45, cy.zoom() * 0.8), renderedPosition: { x: graphEl.clientWidth / 2, y: graphEl.clientHeight / 2 } }); } });
    fitBtn?.addEventListener('click', () => { if (cy) { cy.elements().removeClass('dimmed'); suppressViewportTrack = true; cy.fit(undefined, 28); suppressViewportTrack = false; userViewportModified = false; } });
    relayoutBtn?.addEventListener('click', () => runLayout(false));

    searchEl?.addEventListener('input', () => {
      if (!cy) return;
      const q = searchEl.value.trim().toLowerCase();
      cy.elements().removeClass('dimmed');
      if (!q) return;
      const matched = cy.nodes().filter(n => {
        const d = n.data();
        return `${d.label} ${d.sublabel} ${JSON.stringify(d.meta || {})}`.toLowerCase().includes(q);
      });
      if (matched.length) {
        const hood = matched.closedNeighborhood();
        cy.elements().difference(hood).addClass('dimmed');
        cy.fit(hood, 36);
      } else {
        cy.elements().addClass('dimmed');
      }
    });

    const onTheme = () => {
      if (cy) {
        cy.style([
          ...cyStyle(),
          { selector: 'node.newly-added', style: { 'border-width': 3.5, 'border-color': '#38bdf8' } },
        ]);
      }
    };
    window.addEventListener?.('cloud-soc-themechange', onTheme);

    function clear() {
      for (const t of highlightTimers) clearTimeout(t);
      highlightTimers.clear();
      if (cy) { try { cy.destroy(); } catch {} cy = null; }
      currentModel = null;
      lastModelSignature = '';
      lastTimelineSignature = '';
      lastMitreSignature = '';
      selectedNodeId = null;
      userViewportModified = false;
      graphEl?.replaceChildren();
      inspectorEl?.replaceChildren();
      timelineEl?.replaceChildren();
      mitreEl?.replaceChildren();
      if (searchEl) searchEl.value = '';
      if (legendEl) legendEl.textContent = '실선: 동일 문서에서 확인된 직접 관계 · 점선: 동일 문맥 관계';
    }

    function dispose() {
      clear();
      window.removeEventListener?.('cloud-soc-themechange', onTheme);
    }

    window.addEventListener?.('pagehide', dispose);

    return {
      update,
      runLayout,
      clear,
      dispose,
      getState: () => ({
        hasCy: Boolean(cy),
        nodeCount: cy ? cy.nodes().length : 0,
        edgeCount: cy ? cy.edges().length : 0,
        selectedNodeId,
        userViewportModified,
      }),
    };
  }

  const api = { buildGraphModel, createController };
  if (typeof window !== 'undefined') window.CloudSOCAttackGraph = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})();
