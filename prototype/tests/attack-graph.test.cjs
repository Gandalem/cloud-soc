const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { buildGraphModel } = require('../attack-graph.js');

test('builds observed vs inferred edges honestly when session link is uncertain', () => {
  const model = buildGraphModel([
    {
      alert: {
        id: 'a'.repeat(64),
        title: 'SSH 인증 후 특권 활동 의심',
        rule: 'ATTACK-01',
        risk_level: 'critical',
        source_ip: '203.0.113.42',
        user: 'root',
        host_name: 'prod-auth-01',
        cloud_resource: 'ec2:prod-auth-01',
        organization: 'acme-prod',
        timestamp: '2026-11-25T12:00:00Z',
        event_count: 14,
      },
      condition: { event_count: 14 },
      assessment: {
        type: 'attack_correlation',
        stages: [{ name: 'ssh_failures', count: 10 }, { name: 'sudo_root_metadata', count: 3 }],
        limitations: ['host_user_time_context_only_not_same_session'],
      },
      mitre: {
        tactics: ['Credential Access', 'Privilege Escalation'],
        techniques: [
          { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
          { id: 'T1548.003', name: 'Sudo and Sudo Caching', tactic: 'Privilege Escalation' },
        ],
      },
    },
  ]);

  assert.equal(model.hasSessionLimitation, true);
  assert.ok(model.nodes.some(n => n.kind === 'source_ip' && n.label === '203.0.113.42'));
  assert.ok(model.nodes.some(n => n.kind === 'actor' && n.label === 'root'));
  assert.ok(model.nodes.some(n => n.kind === 'host' && n.label === 'prod-auth-01'));
  assert.ok(model.nodes.some(n => n.kind === 'resource' && n.label === 'ec2:prod-auth-01'));
  assert.ok(model.nodes.some(n => n.kind === 'alert' && n.severity === 'critical'));
  assert.ok(model.edges.some(e => e.relation === 'inferred'));
  assert.ok(model.edges.some(e => e.relation === 'observed'));
  assert.equal(model.mitre.length, 2);
  assert.equal(model.timeline.length, 3);
});

test('never fabricates MITRE mappings or unverified evidence nodes when absent', () => {
  const model = buildGraphModel(
    [{ alert: { id: 'b'.repeat(64), title: '단순 경보', rule: 'AUTH-001', timestamp: '2026-11-25T12:05:00Z' } }],
    [{ alertId: 'b'.repeat(64), evidence: { state: 'raw_missing_or_expired', metadata: { source_ip: '192.0.2.99' } } }]
  );
  assert.equal(model.mitre.length, 0);
  assert.ok(!model.nodes.some(n => n.label === '192.0.2.99'));
  assert.equal(model.timeline.length, 1);
});

test('verified exact_reference evidence enriches graph and timeline safely', () => {
  const model = buildGraphModel(
    [{ alert: { id: 'c'.repeat(64), title: '<script>alert(1)</script>', rule: 'AUTH-001', timestamp: '2026-11-25T12:05:00Z' } }],
    [{
      alertId: 'c'.repeat(64),
      evidence: {
        state: 'exact_reference',
        normalized_event: { timestamp: '2026-11-25T12:04:00Z', action: 'login', outcome: 'failure', host: 'bastion-01', source_ip: '198.51.100.5' },
        security: { fields: { actor: 'ops-user', target_user: 'root' } },
      },
    }]
  );
  assert.ok(model.nodes.some(n => n.kind === 'source_ip' && n.label === '198.51.100.5'));
  assert.ok(model.nodes.some(n => n.kind === 'actor' && n.label === 'ops-user'));
  assert.ok(model.nodes.some(n => n.kind === 'actor' && n.label === 'root'));
  assert.equal(model.timeline[0].kind, 'evidence');
});

test('attack-graph.js and soc-visuals.js avoid unsafe DOM sinks and remote CDNs', () => {
  for (const file of ['attack-graph.js', 'soc-visuals.js']) {
    const src = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.doesNotMatch(src, /innerHTML|outerHTML|eval\(|new Function|https?:\/\/cdn/i, file);
  }
});

test('visuals, Cytoscape, GridStack, and operations CSS satisfy strict CSP without inline style or data URIs', () => {
  const visuals = fs.readFileSync(path.join(__dirname, '..', 'soc-visuals.js'), 'utf8');
  assert.doesNotMatch(visuals, /\bstyle=/i);
  assert.match(visuals, /renderMode:\s*'richText'/);

  const workbench = fs.readFileSync(path.join(__dirname, '..', 'workbench.html'), 'utf8');
  assert.match(workbench, /id="__________cytoscape_stylesheet"/);

  const casesCss = fs.readFileSync(path.join(__dirname, '..', 'cases.css'), 'utf8');
  assert.match(casesCss, /\.__________cytoscape_container/);

  const opsCss = fs.readFileSync(path.join(__dirname, '..', 'operations.css'), 'utf8');
  assert.match(opsCss, /\.soc-echart-box\s*\{[^}]*height:\s*220px/);

  const builderCss = fs.readFileSync(path.join(__dirname, '..', 'dashboard-builder.css'), 'utf8');
  assert.match(builderCss, /\.ui-resizable-se[^}]*background-image:\s*none/);
});

test('graphCtrl.clear wipes rendered elements and vendor notices preserve upstream licenses', () => {
  const vm = require('node:vm');
  const { dom } = require('./live-dom.cjs');
  const d = dom();
  const makeEl = tag => d.element(tag);
  const graphEl = makeEl('div'), inspectorEl = makeEl('div'), timelineEl = makeEl('div'), mitreEl = makeEl('div');
  const searchEl = makeEl('input'), legendEl = makeEl('p');
  searchEl.value = '203.0.113.42';
  const context = { document: { documentElement: { dataset: { theme: 'light' } }, createElement: makeEl }, window: { addEventListener(){}, removeEventListener(){} }, URLSearchParams, Date };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'attack-graph.js'), 'utf8'), context);
  const ctrl = context.window.CloudSOCAttackGraph.createController({ graphEl, inspectorEl, timelineEl, mitreEl, searchEl, legendEl });
  ctrl.update([{ alert: { id: 'a1', title: 'SENSITIVE_ALERT', source_ip: '203.0.113.42', timestamp: '2026-11-25T12:00:00Z' }, mitre: { tactics: ['Execution'], techniques: [{ id: 'T1059', name: 'Shell', tactic: 'Execution' }] } }]);
  assert.ok(graphEl.children.length > 0);
  assert.ok(timelineEl.children.length > 0);
  assert.ok(mitreEl.children.length > 0);
  ctrl.clear();
  assert.equal(graphEl.children.length, 0);
  assert.equal(inspectorEl.children.length, 0);
  assert.equal(timelineEl.children.length, 0);
  assert.equal(mitreEl.children.length, 0);
  assert.equal(searchEl.value, '');

  const gsLicense = fs.readFileSync(path.join(__dirname, '..', 'vendor', 'gridstack-all.js.LICENSE.txt'), 'utf8');
  assert.match(gsLicense, /GridStack 11\.5\.1.*Alain Dumesny/s);
  const notice = fs.readFileSync(path.join(__dirname, '..', 'vendor', 'NOTICE.txt'), 'utf8');
  assert.match(notice, /Apache ECharts/);
  assert.match(notice, /Mike Bostock/);
  assert.match(notice, /Baidu Inc/);
  assert.match(notice, /Microsoft Corporation/);
  assert.match(notice, /Cytoscape Consortium/);
  assert.match(notice, /Alain Dumesny/);
  assert.match(notice, /Cole Bemis.*Feather/);
});
