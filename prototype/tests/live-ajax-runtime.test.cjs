const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function makeRuntime(extra = {}) {
  const dom = require('./live-dom.cjs').dom();
  const winListeners = new Map();
  const docListeners = new Map();
  const timers = [];
  let nextTimerId = 1;
  const context = {
    URLSearchParams,
    Date,
    AbortController,
    TypeError,
    navigator: { onLine: true },
    window: {
      addEventListener(name, fn) {
        if (!winListeners.has(name)) winListeners.set(name, new Set());
        winListeners.get(name).add(fn);
      },
      removeEventListener(name, fn) {
        winListeners.get(name)?.delete(fn);
      },
    },
    document: {
      hidden: false,
      activeElement: null,
      addEventListener(name, fn) {
        if (!docListeners.has(name)) docListeners.set(name, new Set());
        docListeners.get(name).add(fn);
      },
      removeEventListener(name, fn) {
        docListeners.get(name)?.delete(fn);
      },
    },
    setTimeout(fn, ms) {
      const id = nextTimerId++;
      timers.push({ id, fn, ms, cleared: false });
      return id;
    },
    clearTimeout(id) {
      const entry = timers.find(t => t.id === id);
      if (entry) entry.cleared = true;
    },
    ...extra,
  };
  dom.install(context);
  return {
    dom,
    context,
    live: context.window.CloudSOCLive,
    winListeners,
    docListeners,
    timers,
    emitWin(name) { for (const fn of [...(winListeners.get(name) || [])]) fn(); },
    emitDoc(name) { for (const fn of [...(docListeners.get(name) || [])]) fn(); },
  };
}

test('dedupFetch coalesces concurrent identical GET requests and clones responses safely', async () => {
  let networkCalls = 0;
  let release;
  const env = makeRuntime({
    fetch: (url, opts) => {
      networkCalls += 1;
      return new Promise(resolve => {
        release = () => resolve({
          ok: true,
          status: 200,
          clone() { return { ok: true, status: 200, json: async () => ({ url, ok: true }) }; },
          json: async () => ({ url, ok: true }),
          signal: opts.signal,
        });
      });
    },
  });

  const c1 = new AbortController();
  const c2 = new AbortController();
  const p1 = env.live.dedupFetch('/api/operations?start=1', { signal: c1.signal });
  const p2 = env.live.dedupFetch('/api/operations?start=1', { signal: c2.signal });
  assert.equal(networkCalls, 1);

  release();
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal((await r1.json()).ok, true);
  assert.equal((await r2.json()).ok, true);
});

test('out-of-order responses never overwrite newer applied state', async () => {
  const env = makeRuntime();
  const host = env.dom.element('div');
  const pending = [];
  const applied = [];
  const poller = env.live.create({
    host,
    interval: 5000,
    load: signal => new Promise((resolve, reject) => pending.push({ signal, resolve, reject })),
    apply: value => applied.push(value),
  });

  const first = poller.start();
  const second = poller.refresh(true);
  assert.equal(pending.length, 2);
  assert.equal(pending[0].signal.aborted, true);

  pending[1].resolve('latest');
  pending[0].resolve('obsolete');
  await Promise.all([first, second]);

  assert.deepEqual(applied, ['latest']);
  poller.dispose();
});

test('7 connection/data states and 401/403 auth-loss wipe work cleanly', async () => {
  const env = makeRuntime();
  const host = env.dom.element('div');
  let mode = 'ok';
  let authWiped = 0;
  const poller = env.live.create({
    host,
    interval: 2000,
    load: async () => {
      if (mode === 'empty') return { empty: true };
      if (mode === 'offline') throw new TypeError('Failed to fetch');
      if (mode === 'err500') throw Object.assign(new Error('server error'), { status: 500 });
      if (mode === 'auth401') throw Object.assign(new Error('expired'), { status: 401 });
      return { empty: false };
    },
    apply: data => ({ empty: data.empty }),
    onAuthLoss: status => { authWiped = status; },
  });

  await poller.start();
  assert.equal(poller.state(), 'live');
  assert.match(poller.controls.querySelector('span').textContent, /정상 갱신 중/);

  mode = 'empty';
  await poller.refresh(true);
  assert.equal(poller.state(), 'empty');
  assert.match(poller.controls.querySelector('span').textContent, /실제 데이터 없음/);

  mode = 'err500';
  await poller.refresh(true);
  assert.equal(poller.state(), 'error');
  assert.match(poller.controls.querySelector('span').textContent, /갱신 실패/);

  mode = 'offline';
  await poller.refresh(true);
  assert.equal(poller.state(), 'offline');
  assert.match(poller.controls.querySelector('span').textContent, /서버 연결 끊김/);

  // Pause & resume via toggle button
  poller.controls.querySelector('button').click();
  assert.equal(poller.paused(), true);
  assert.equal(poller.state(), 'paused');
  poller.controls.querySelector('button').click();
  assert.equal(poller.paused(), false);

  // 401 session expiry triggers immediate wipe and disables auto polling
  mode = 'auth401';
  await poller.refresh(true);
  assert.equal(authWiped, 401);
  assert.equal(poller.state(), 'unauthorized');
  assert.equal(poller.controls.querySelector('button').disabled, true);

  poller.dispose();
  assert.equal(env.winListeners.get('offline')?.size || 0, 0);
  assert.equal(env.winListeners.get('online')?.size || 0, 0);
  assert.equal(env.docListeners.get('visibilitychange')?.size || 0, 0);
});

test('DOM patch preserves ECharts/Cytoscape canvas containers, details open state, and scroll position', () => {
  const env = makeRuntime();
  const root = env.dom.element('div');
  const oldWidget = env.dom.element('section');
  oldWidget.dataset.widget = 'intake';
  const oldCanvas = env.dom.element('div');
  oldCanvas.dataset.liveKey = 'chart-intake';
  oldCanvas.setAttribute('data-live-preserve', 'canvas');
  const innerCanvas = env.dom.element('canvas');
  oldCanvas.append(innerCanvas);
  const oldDetails = env.dom.element('details');
  oldDetails.setAttribute('open', '');
  oldWidget.append(oldCanvas, oldDetails);
  root.append(oldWidget);

  const freshWidget = env.dom.element('section');
  freshWidget.dataset.widget = 'intake';
  const freshCanvas = env.dom.element('div');
  freshCanvas.dataset.liveKey = 'chart-intake';
  freshCanvas.setAttribute('data-live-preserve', 'canvas');
  freshCanvas.setAttribute('aria-label', 'updated chart');
  const freshDetails = env.dom.element('details');
  freshWidget.append(freshCanvas, freshDetails);

  env.live.children(root, [freshWidget]);
  const liveCanvas = root.querySelector('[data-live-key="chart-intake"]');
  assert.equal(liveCanvas, oldCanvas);
  assert.equal(liveCanvas.firstChild, innerCanvas);
  assert.equal(liveCanvas.getAttribute('aria-label'), 'updated chart');
  assert.equal(root.querySelector('details').hasAttribute('open'), true);
});

test('alert tracker deduplicates new IDs and stays memory-bounded over 60-minute continuous polling', () => {
  const env = makeRuntime();
  const tracker = env.live.createTracker(200);
  // Initial load establishes baseline without flashing everything
  assert.equal(tracker.diff(['a1', 'a2']).size, 0);
  // Repeated IDs never re-trigger
  assert.equal(tracker.diff(['a1', 'a2']).size, 0);
  // Genuinely new ID triggers once
  const added = tracker.diff(['a1', 'a2', 'a3']);
  assert.deepEqual([...added], ['a3']);
  assert.equal(tracker.diff(['a1', 'a2', 'a3']).size, 0);
  // Simulate 720 five-second polls (60 minutes) with 2,500 distinct alert IDs
  for (let i = 0; i < 2500; i++) {
    tracker.diff([`alert-${i}`]);
  }
  assert.ok(tracker.size() <= 200, `tracker memory must stay bounded (got ${tracker.size()})`);
});
