/* Same-origin AJAX live polling runtime: deduplication, AbortController ordering, 7-state status, auth-loss wipe, and state-preserving DOM patching. */
(() => {
  'use strict';

  const INTERVALS = Object.freeze({
    urgent: 2000,
    logs: 3000,
    map: 5000,
    kpi: 5000,
    cases: 5000,
    attackGraph: 5000,
    agents: 10000,
    rules: 10000,
  });

  const inFlight = new Map();

  function isAuthError(error) {
    const status = Number(error?.status);
    return status === 401 || status === 403 || Boolean(error?.login);
  }

  function isOfflineError(error) {
    if (typeof navigator !== 'undefined' && navigator.onLine === false) return true;
    const status = Number(error?.status);
    if (status === 502 || status === 503 || status === 504) return true;
    if (!error) return false;
    return error.name === 'TypeError' || error.name === 'AbortError' || error.offline === true;
  }

  /* Coalesce concurrent identical same-origin GET requests while isolating per-caller AbortSignal. */
  function dedupFetch(url, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    if (method !== 'GET' || typeof fetch !== 'function') {
      return fetch(url, { credentials: 'same-origin', cache: 'no-store', ...options });
    }
    const callerSignal = options.signal || null;
    if (callerSignal?.aborted) {
      return Promise.reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
    }
    const key = String(url);
    let entry = inFlight.get(key);
    if (!entry) {
      const sharedController = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const fetchOptions = { credentials: 'same-origin', cache: 'no-store', ...options };
      if (sharedController) fetchOptions.signal = sharedController.signal;
      else delete fetchOptions.signal;
      const promise = fetch(url, fetchOptions).finally(() => {
        if (inFlight.get(key) === entry) inFlight.delete(key);
      });
      entry = { controller: sharedController, promise, waiters: 0 };
      inFlight.set(key, entry);
    }
    entry.waiters += 1;

    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        if (callerSignal) callerSignal.removeEventListener?.('abort', onAbort);
        entry.waiters = Math.max(0, entry.waiters - 1);
        fn(value);
      };
      const onAbort = () => {
        if (settled) return;
        settled = true;
        entry.waiters = Math.max(0, entry.waiters - 1);
        if (entry.waiters === 0) {
          entry.controller?.abort();
          if (inFlight.get(key) === entry) inFlight.delete(key);
        }
        reject(Object.assign(new Error('Aborted'), { name: 'AbortError' }));
      };
      if (callerSignal) callerSignal.addEventListener?.('abort', onAbort, { once: true });
      entry.promise.then(
        response => {
          const cloned = typeof response?.clone === 'function' ? response.clone() : response;
          finish(resolve, cloned);
        },
        error => finish(reject, error)
      );
    });
  }

  /* Bounded ID tracker for one-time subtle highlight of genuinely new alerts (O(1) bounded memory). */
  function createTracker(maxSize = 500) {
    const seen = new Set();
    let initialized = false;
    function remember(id) {
      if (!id) return;
      if (seen.has(id)) return;
      if (seen.size >= maxSize) {
        const oldest = seen.values().next().value;
        if (oldest !== undefined) seen.delete(oldest);
      }
      seen.add(id);
    }
    return {
      diff(ids) {
        const list = Array.isArray(ids) ? ids.filter(Boolean) : [];
        if (!initialized) {
          initialized = true;
          list.forEach(remember);
          return new Set();
        }
        const added = new Set();
        for (const id of list) {
          if (!seen.has(id)) {
            added.add(id);
            remember(id);
          }
        }
        return added;
      },
      reset() {
        seen.clear();
        initialized = false;
      },
      has(id) { return seen.has(id); },
      size() { return seen.size; },
    };
  }

  function highlightNew(el) {
    if (!el || el.dataset?.liveHighlighted === '1') return;
    if (el.dataset) el.dataset.liveHighlighted = '1';
    el.classList?.add('soc-alert-new');
    if (typeof setTimeout === 'function') {
      setTimeout(() => { el.classList?.remove('soc-alert-new'); }, 2400);
    }
  }

  const key = n => n.nodeType === 1
    ? (n.id || n.dataset?.liveKey || n.dataset?.widget || n.dataset?.instance || n.getAttribute?.('href') || '')
    : '';

  function preserveCanvas(el) {
    return el?.nodeType === 1 && el.getAttribute?.('data-live-preserve') === 'canvas';
  }

  function patch(old, fresh) {
    if (old.nodeType !== fresh.nodeType || old.nodeName !== fresh.nodeName) {
      old.replaceWith(fresh);
      return;
    }
    if (old.nodeType === 3) {
      if (old.data !== fresh.data) old.data = fresh.data;
      return;
    }
    if (old.nodeType !== 1) return;

    const scrollTop = typeof old.scrollTop === 'number' ? old.scrollTop : 0;
    const scrollLeft = typeof old.scrollLeft === 'number' ? old.scrollLeft : 0;
    const isFocusedInput = typeof document !== 'undefined' && document.activeElement === old
      && ['INPUT', 'TEXTAREA', 'SELECT'].includes(old.nodeName);

    for (const a of [...old.attributes]) {
      if (!fresh.hasAttribute(a.name) && a.name !== 'open' && a.name !== 'data-live-highlighted') {
        if (isFocusedInput && (a.name === 'value' || a.name === 'checked')) continue;
        old.removeAttribute(a.name);
      }
    }
    for (const a of [...fresh.attributes]) {
      if (a.name === 'open') continue;
      if (isFocusedInput && (a.name === 'value' || a.name === 'checked')) continue;
      if (a.name === 'class' && old.classList?.contains('soc-alert-new')) {
        const merged = a.value.includes('soc-alert-new') ? a.value : `${a.value} soc-alert-new`.trim();
        if (old.getAttribute('class') !== merged) old.setAttribute('class', merged);
        continue;
      }
      if (old.getAttribute(a.name) !== a.value) old.setAttribute(a.name, a.value);
    }

    // Preserve live ECharts / Cytoscape canvas DOM inside canvas containers.
    if (preserveCanvas(old) && preserveCanvas(fresh)) {
      return;
    }

    children(old, [...fresh.childNodes]);

    if (scrollTop && typeof old.scrollTop === 'number') old.scrollTop = scrollTop;
    if (scrollLeft && typeof old.scrollLeft === 'number') old.scrollLeft = scrollLeft;
  }

  function children(target, fresh) {
    const wanted = [...fresh];
    const prior = [...target.childNodes];
    const used = new Set();
    const scrollTop = typeof target.scrollTop === 'number' ? target.scrollTop : 0;
    const scrollLeft = typeof target.scrollLeft === 'number' ? target.scrollLeft : 0;

    for (let i = 0; i < wanted.length; i++) {
      const next = wanted[i];
      const id = key(next);
      const old = id
        ? prior.find(n => !used.has(n) && key(n) === id)
        : prior.find(n => !used.has(n) && !key(n) && n.nodeType === next.nodeType && n.nodeName === next.nodeName);
      if (old) {
        used.add(old);
        if (target.childNodes[i] !== old) target.insertBefore(old, target.childNodes[i] || null);
        patch(old, next);
      } else {
        target.insertBefore(next, target.childNodes[i] || null);
      }
    }
    for (const n of prior) {
      if (!used.has(n) && n.parentNode === target) n.remove();
    }
    if (scrollTop && typeof target.scrollTop === 'number') target.scrollTop = scrollTop;
    if (scrollLeft && typeof target.scrollLeft === 'number') target.scrollLeft = scrollLeft;
  }

  function notice(host, label = '새 기록') {
    const button = document.createElement('button');
    button.type = 'button';
    button.hidden = true;
    button.className = 'live-pending';
    let action = null;
    button.addEventListener('click', () => {
      const run = action;
      action = null;
      button.hidden = true;
      run?.();
    });
    host.prepend(button);
    return {
      offer(count, apply) {
        action = apply;
        button.hidden = false;
        button.textContent = count ? `${label} ${count}건 · 반영` : '변경된 내용 반영';
      },
      clear() {
        action = null;
        button.hidden = true;
      },
      button,
    };
  }

  function create({
    load,
    apply,
    host,
    interval = 10000,
    timeout = 20000,
    staleAfter,
    enabled = () => true,
    onError = () => {},
    onAuthLoss,
    label = '정상 갱신 중',
  }) {
    let serial = 0;
    let controller = null;
    let timer = null;
    let staleTimer = null;
    let paused = false;
    let disposed = false;
    let authLost = false;
    let emptyData = false;
    let currentState = 'live';
    let last = null;
    let failures = 0;

    const staleLimit = Number.isFinite(staleAfter) ? staleAfter : Math.max(interval * 3, 30000);
    const intervalSec = Math.max(1, Math.round(interval / 1000));

    const controls = document.createElement('div');
    controls.className = 'live-controls';
    controls.dataset.liveState = 'live';

    const toggle = document.createElement('button');
    const manual = document.createElement('button');
    const state = document.createElement('span');
    toggle.type = manual.type = 'button';
    manual.textContent = '지금 갱신';
    state.setAttribute('role', 'status');
    state.setAttribute('aria-live', 'polite');
    controls.append(toggle, manual, state);
    host?.append(controls);

    function stamp() {
      return last ? new Date(last).toLocaleTimeString('ko-KR', { timeZone: 'Asia/Seoul', hour12: false }) : '없음';
    }

    function isStale() {
      return Boolean(last && (Date.now() - last) >= staleLimit);
    }

    function clearStaleTimer() {
      if (staleTimer !== null) {
        clearTimeout(staleTimer);
        staleTimer = null;
      }
    }

    function armStaleTimer() {
      clearStaleTimer();
      if (disposed || !last || authLost) return;
      const remaining = Math.max(1000, staleLimit - (Date.now() - last));
      staleTimer = setTimeout(() => {
        staleTimer = null;
        if (!disposed && !authLost && isStale() && (paused || failures > 0 || currentState === 'offline')) {
          updateStatus('stale');
        }
      }, remaining);
    }

    function updateStatus(mode = null) {
      let nextMode = mode;
      if (!nextMode) {
        if (authLost) nextMode = currentState === 'unauthorized' ? 'unauthorized' : 'forbidden';
        else if (typeof navigator !== 'undefined' && navigator.onLine === false) nextMode = 'offline';
        else if (paused) nextMode = isStale() ? 'stale' : 'paused';
        else if (typeof document !== 'undefined' && document.hidden) nextMode = 'hidden';
        else if (failures > 0) nextMode = isStale() ? 'stale' : 'error';
        else if (emptyData) nextMode = 'empty';
        else nextMode = 'live';
      }
      currentState = nextMode;
      controls.dataset.liveState = nextMode;
      toggle.textContent = paused ? '자동 갱신 재개' : '자동 갱신 일시정지';
      toggle.setAttribute('aria-pressed', String(paused));
      toggle.disabled = authLost;

      const messages = {
        live: `${label} (${intervalSec}초)`,
        empty: `${label} (${intervalSec}초) · 실제 데이터 없음`,
        paused: '자동 갱신 일시정지',
        hidden: '다른 탭에서 대기',
        stale: paused ? '자동 갱신 일시정지 · 오래된 데이터' : '오래된 데이터 · 갱신 실패 · 이전 조회 내용 유지',
        error: '갱신 실패 · 이전 조회 내용 유지',
        offline: '서버 연결 끊김 · 갱신 실패 · 이전 조회 내용 유지',
        unauthorized: '세션 만료 · 다시 로그인 필요',
        forbidden: '조회 권한 부족 · 자동 갱신 중지',
      };
      state.textContent = (messages[nextMode] || label) + ' · 마지막 성공 ' + stamp();
    }

    function cancel() {
      serial++;
      controller?.abort();
      controller = null;
      clearTimeout(timer);
      timer = null;
    }

    function backoffMs() {
      if (failures <= 0) return interval;
      return Math.min(60000, interval * 2 ** Math.min(failures, 4));
    }

    function schedule() {
      clearTimeout(timer);
      timer = null;
      const offline = typeof navigator !== 'undefined' && navigator.onLine === false;
      if (!disposed && !paused && !authLost && !offline && !(typeof document !== 'undefined' && document.hidden)) {
        timer = setTimeout(() => refresh(false), backoffMs());
      }
    }

    async function refresh(manualRequest = true) {
      if (disposed) return;
      if (authLost && !manualRequest) return;
      if (!manualRequest && (paused || (typeof document !== 'undefined' && document.hidden) || !enabled())) {
        schedule();
        return;
      }
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        failures++;
        updateStatus('offline');
        armStaleTimer();
        onError(Object.assign(new Error('서버 연결이 끊어졌습니다. 마지막 조회 내용을 유지합니다.'), { offline: true }), {
          manual: manualRequest,
          lastSuccess: last,
          state: 'offline',
        });
        return;
      }
      cancel();
      const ticket = serial;
      const active = new AbortController();
      controller = active;
      const deadline = setTimeout(() => active.abort(), timeout);
      manual.disabled = true;
      try {
        const value = await load(active.signal, { manual: manualRequest });
        if (ticket!==serial || disposed || active.signal.aborted) return;
        const applied = await apply(value, { manual: manualRequest });
        if (ticket!==serial) return;
        last = Date.now();
        failures = 0;
        authLost = false;
        if (applied && typeof applied === 'object' && 'empty' in applied) {
          emptyData = Boolean(applied.empty);
        }
        updateStatus(emptyData ? 'empty' : 'live');
        armStaleTimer();
      } catch (error) {
        if (ticket === serial && !disposed) {
          failures++;
          if (isAuthError(error)) {
            authLost = true;
            const status = Number(error?.status) === 401 || error?.login ? 401 : 403;
            updateStatus(status === 401 ? 'unauthorized' : 'forbidden');
            clearStaleTimer();
            try { onAuthLoss?.(status, error); } catch {}
            onError(error, { manual: manualRequest, lastSuccess: last, state: currentState, status });
          } else {
            const offline = isOfflineError(error);
            updateStatus(isStale() ? 'stale' : offline ? 'offline' : 'error');
            armStaleTimer();
            onError(error, { manual: manualRequest, lastSuccess: last, state: currentState });
          }
        }
      } finally {
        clearTimeout(deadline);
        if (ticket === serial) {
          controller = null;
          manual.disabled = false;
          schedule();
        }
      }
    }

    function visibility() {
      cancel();
      manual.disabled = false;
      updateStatus();
      if (!(typeof document !== 'undefined' && document.hidden) && !paused && !authLost) {
        refresh(false);
      }
    }

    function onOffline() {
      cancel();
      manual.disabled = false;
      updateStatus('offline');
      armStaleTimer();
    }

    function onOnline() {
      if (disposed || authLost) return;
      failures = 0;
      updateStatus();
      if (!paused && !(typeof document !== 'undefined' && document.hidden)) {
        refresh(false);
      }
    }

    toggle.addEventListener('click', () => {
      if (authLost) return;
      paused = !paused;
      cancel();
      manual.disabled = false;
      updateStatus();
      if (paused) armStaleTimer();
      else refresh(false);
    });
    manual.addEventListener('click', () => refresh(true));
    document.addEventListener?.('visibilitychange', visibility);
    window.addEventListener?.('offline', onOffline);
    window.addEventListener?.('online', onOnline);

    function dispose() {
      disposed = true;
      cancel();
      clearStaleTimer();
      document.removeEventListener?.('visibilitychange', visibility);
      window.removeEventListener?.('offline', onOffline);
      window.removeEventListener?.('online', onOnline);
    }

    window.addEventListener?.('pagehide', dispose, { once: true });
    updateStatus();

    return {
      refresh,
      cancel,
      dispose,
      start: () => refresh(true),
      paused: () => paused,
      state: () => currentState,
      setEmpty: value => {
        emptyData = Boolean(value);
        if (currentState === 'live' || currentState === 'empty') {
          updateStatus(emptyData ? 'empty' : 'live');
        }
      },
      controls,
    };
  }

  const api = {
    create,
    children,
    patch,
    notice,
    dedupFetch,
    createTracker,
    highlightNew,
    isAuthError,
    isOfflineError,
    intervals: INTERVALS,
  };
  if (typeof window !== 'undefined') window.CloudSOCLive = api;
  if (typeof module !== 'undefined') module.exports = api;
})();
