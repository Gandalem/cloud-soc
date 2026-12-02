/* Shared Lucide SVG icon & Apache ECharts visualization layer (self-hosted, zero CDN). */
(() => {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const charts = new Map();
  let worldGeoPromise = null;
  let worldGeoMeta = null;

  function isDark() {
    return document.documentElement.dataset.theme === 'dark';
  }

  function palette() {
    const dark = isDark();
    return {
      dark,
      bg: 'transparent',
      panel: dark ? '#0e1729' : '#ffffff',
      soft: dark ? '#142138' : '#f8fafc',
      border: dark ? '#1e2f4d' : '#d8e1ec',
      grid: dark ? 'rgba(148, 163, 184, 0.14)' : 'rgba(15, 23, 42, 0.08)',
      text: dark ? '#e6eef8' : '#0f172a',
      muted: dark ? '#8ba2bf' : '#5b6c82',
      blue: dark ? '#3b82f6' : '#1d4ed8',
      blueLight: dark ? '#60a5fa' : '#2563eb',
      cyan: dark ? '#22d3ee' : '#0891b2',
      emerald: dark ? '#10b981' : '#059669',
      amber: dark ? '#f59e0b' : '#d97706',
      orange: dark ? '#f97316' : '#ea580c',
      rose: dark ? '#f43f5e' : '#dc2626',
      violet: dark ? '#a78bfa' : '#7c3aed',
      mapLand: dark ? '#162540' : '#dce6f2',
      mapBorder: dark ? '#243a5e' : '#ffffff',
      mapHover: dark ? '#243d66' : '#bfdbfe',
      tooltipBg: dark ? 'rgba(9, 15, 28, 0.96)' : 'rgba(255, 255, 255, 0.97)',
      tooltipBorder: dark ? '#2d466e' : '#cbd5e1',
      series: dark
        ? ['#3b82f6', '#22d3ee', '#10b981', '#f59e0b', '#f43f5e', '#a78bfa']
        : ['#1d4ed8', '#0891b2', '#059669', '#d97706', '#dc2626', '#7c3aed'],
    };
  }

  /* Safe Lucide icon builder using DOM createElementNS only. */
  function icon(name, size = 16, className = 'soc-icon') {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.85');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    if (className) svg.setAttribute('class', className);

    const def = window.lucide?.icons?.[name];
    if (Array.isArray(def)) {
      for (const entry of def) {
        if (!Array.isArray(entry) || typeof entry[0] !== 'string') continue;
        const el = document.createElementNS(SVG_NS, entry[0]);
        const attrs = entry[1] || {};
        for (const [k, v] of Object.entries(attrs)) {
          if (k === 'key') continue;
          el.setAttribute(k, String(v));
        }
        svg.append(el);
      }
    } else {
      const fallback = document.createElementNS(SVG_NS, 'circle');
      fallback.setAttribute('cx', '12');
      fallback.setAttribute('cy', '12');
      fallback.setAttribute('r', '5');
      svg.append(fallback);
    }
    return svg;
  }

  function escapeText(value) {
    return String(value ?? '').replace(/[&<>"']/g, ch => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
    ));
  }

  function disposeStale() {
    for (const [el, entry] of charts.entries()) {
      if (!el.isConnected) {
        entry.observer?.disconnect();
        try { entry.instance.dispose(); } catch {}
        charts.delete(el);
      }
    }
  }

  function renderChart(container, buildOption, { onClick, fingerprint, mergeOnUpdate = true } = {}) {
    if (!window.echarts || !container) return false;
    disposeStale();
    const currentTheme = isDark() ? 'dark' : 'light';
    let entry = charts.get(container);
    const isExisting = Boolean(entry);
    if (!entry) {
      const instance = window.echarts.init(container, null, { renderer: 'canvas' });
      const observer = typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            if (container.isConnected && container.clientWidth > 0) {
              try { instance.resize(); } catch {}
            }
          })
        : null;
      observer?.observe(container);
      entry = { instance, observer, buildOption, onClick: null, fingerprint: null, theme: currentTheme };
      charts.set(container, entry);
    }
    entry.buildOption = buildOption;
    if (entry.onClick) {
      entry.instance.off('click', entry.onClick);
      entry.onClick = null;
    }
    if (typeof onClick === 'function') {
      entry.onClick = onClick;
      entry.instance.on('click', onClick);
    }
    if (isExisting && fingerprint !== undefined && entry.fingerprint === fingerprint && entry.theme === currentTheme) {
      return true;
    }
    const themeChanged = entry.theme !== currentTheme;
    const isUpdate = isExisting && !themeChanged && mergeOnUpdate;
    try {
      entry.instance.setOption(buildOption(palette(), { isUpdate }), {
        notMerge: !isUpdate,
        lazyUpdate: true,
      });
      entry.fingerprint = fingerprint;
      entry.theme = currentTheme;
    } catch {
      return false;
    }
    return true;
  }

  function rethemeAll() {
    disposeStale();
    const p = palette();
    const currentTheme = p.dark ? 'dark' : 'light';
    for (const entry of charts.values()) {
      try {
        entry.instance.setOption(entry.buildOption(p, { isUpdate: false }), { notMerge: true, lazyUpdate: true });
        entry.theme = currentTheme;
      } catch {}
    }
  }

  window.addEventListener('cloud-soc-themechange', rethemeAll);
  window.addEventListener('pagehide', () => {
    for (const entry of charts.values()) {
      entry.observer?.disconnect();
      try { entry.instance.dispose(); } catch {}
    }
    charts.clear();
  });

  function formatKstShort(value) {
    if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return '';
    return new Date(value).toLocaleTimeString('ko-KR', {
      timeZone: 'Asia/Seoul', hour: '2-digit', minute: '2-digit', hour12: false,
    });
  }

  function formatKstFull(value) {
    if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return '미관측';
    return new Date(value).toLocaleString('ko-KR', {
      timeZone: 'Asia/Seoul', hour12: false,
    });
  }

  /* Time-series (smooth area line, bar, or heatmap) */
  function renderSeries(container, buckets, { type = 'line', colorKey = 'blue', unit = '건', label = '건수' } = {}) {
    if (!window.echarts || !container || !Array.isArray(buckets) || !buckets.length) return false;
    const fingerprint = JSON.stringify({ type, colorKey, unit, label, b: buckets.map(b => [b.time, b.count]) });
    return renderChart(container, p => {
      const color = p[colorKey] || p.blue;
      const times = buckets.map(b => formatKstShort(b.time));
      const values = buckets.map(b => b.count);
      if (type === 'heatmap') {
        const cols = 12;
        const points = buckets.map((b, i) => [i % cols, Math.floor(i / cols), b.count]);
        const max = Math.max(1, ...values);
        return {
          animationDuration: 300,
          tooltip: {
            trigger: 'item',
            renderMode: 'richText',
            confine: true,
            backgroundColor: p.tooltipBg,
            borderColor: p.tooltipBorder,
            textStyle: { color: p.text, fontSize: 12 },
            formatter: params => {
              const idx = params.data[1] * cols + params.data[0];
              const row = buckets[idx];
              return `${formatKstFull(row?.time)}\n${Number(params.data[2]).toLocaleString('ko-KR')}${unit}`;
            },
          },
          grid: { left: 10, right: 10, top: 10, bottom: 10 },
          xAxis: { type: 'category', data: Array.from({ length: cols }, (_, i) => String(i + 1)), show: false },
          yAxis: { type: 'category', data: Array.from({ length: Math.ceil(buckets.length / cols) }, (_, i) => String(i + 1)), show: false },
          visualMap: { min: 0, max, show: false, inRange: { color: p.dark ? ['#13223b', '#1d4ed8', '#38bdf8'] : ['#e0ecff', '#3b82f6', '#1e3a8a'] } },
          series: [{ type: 'heatmap', data: points, itemStyle: { borderRadius: 3, borderColor: p.panel, borderWidth: 2 } }],
        };
      }
      const isBar = type === 'bar';
      return {
        animationDuration: 350,
        tooltip: {
          trigger: 'axis',
          renderMode: 'richText',
          confine: true,
          backgroundColor: p.tooltipBg,
          borderColor: p.tooltipBorder,
          textStyle: { color: p.text, fontSize: 12 },
          formatter: items => {
            const it = items[0];
            if (!it) return '';
            const row = buckets[it.dataIndex];
            return `${formatKstFull(row?.time)}\n${label}: ${Number(it.value).toLocaleString('ko-KR')}${unit}`;
          },
        },
        grid: { left: 42, right: 14, top: 16, bottom: 26 },
        xAxis: {
          type: 'category',
          data: times,
          boundaryGap: isBar,
          axisLine: { lineStyle: { color: p.border } },
          axisLabel: { color: p.muted, fontSize: 11, hideOverlap: true },
          axisTick: { show: false },
        },
        yAxis: {
          type: 'value',
          minInterval: 1,
          splitNumber: 4,
          axisLabel: { color: p.muted, fontSize: 11 },
          splitLine: { lineStyle: { color: p.grid, type: 'dashed' } },
        },
        series: [{
          name: label,
          type: isBar ? 'bar' : 'line',
          data: values,
          smooth: isBar ? false : 0.35,
          symbol: 'circle',
          symbolSize: values.length > 36 ? 3 : 6,
          showSymbol: values.length <= 24,
          barMaxWidth: 22,
          itemStyle: { color, borderRadius: isBar ? [4, 4, 0, 0] : 0 },
          lineStyle: isBar ? undefined : { width: 2.4, color },
          areaStyle: isBar ? undefined : {
            color: {
              type: 'linear', x: 0, y: 0, x2: 0, y2: 1,
              colorStops: [
                { offset: 0, color: p.dark ? 'rgba(59,130,246,0.34)' : 'rgba(29,78,216,0.20)' },
                { offset: 1, color: 'rgba(59,130,246,0.01)' },
              ],
            },
          },
        }],
      };
    }, { fingerprint, mergeOnUpdate: type !== 'heatmap' });
  }

  /* Donut or Horizontal Bar breakdown */
  function renderBreakdown(container, items, { type = 'donut', colors, unit = '건' } = {}) {
    if (!window.echarts || !container || !Array.isArray(items) || !items.length) return false;
    const total = items.reduce((sum, item) => sum + (Number(item.count) || 0), 0);
    if (!total) return false;
    const fingerprint = JSON.stringify({ type, unit, i: items.map(r => [r.title, r.count]) });
    return renderChart(container, p => {
      const cols = colors || p.series;
      if (type === 'bar' || type === 'stacked') {
        return {
          animationDuration: 300,
          tooltip: {
            trigger: 'axis',
            renderMode: 'richText',
            confine: true,
            axisPointer: { type: 'shadow' },
            backgroundColor: p.tooltipBg,
            borderColor: p.tooltipBorder,
            textStyle: { color: p.text, fontSize: 12 },
            formatter: list => {
              const it = Array.isArray(list) ? list[0] : list;
              if (!it) return '';
              return `${it.name}: ${Number(it.value).toLocaleString('ko-KR')}${unit}`;
            },
          },
          grid: { left: 96, right: 28, top: 10, bottom: 20 },
          xAxis: {
            type: 'value',
            minInterval: 1,
            axisLabel: { color: p.muted, fontSize: 11 },
            splitLine: { lineStyle: { color: p.grid, type: 'dashed' } },
          },
          yAxis: {
            type: 'category',
            inverse: true,
            data: items.map(r => r.title),
            axisLine: { lineStyle: { color: p.border } },
            axisLabel: { color: p.text, fontSize: 11.5, width: 84, overflow: 'truncate' },
            axisTick: { show: false },
          },
          series: [{
            type: 'bar',
            barMaxWidth: 16,
            data: items.map((r, i) => ({
              value: r.count,
              itemStyle: { color: cols[i % cols.length], borderRadius: [0, 4, 4, 0] },
            })),
            label: { show: true, position: 'right', color: p.muted, fontSize: 11 },
          }],
        };
      }
      return {
        animationDuration: 350,
        tooltip: {
          trigger: 'item',
          renderMode: 'richText',
          confine: true,
          backgroundColor: p.tooltipBg,
          borderColor: p.tooltipBorder,
          textStyle: { color: p.text, fontSize: 12 },
          formatter: params => `${params.name}: ${Number(params.value).toLocaleString('ko-KR')}${unit} (${params.percent}%)`,
        },
        legend: {
          orient: 'vertical',
          right: 6,
          top: 'middle',
          itemWidth: 10,
          itemHeight: 10,
          textStyle: { color: p.text, fontSize: 12 },
        },
        series: [{
          type: 'pie',
          radius: ['56%', '78%'],
          center: ['34%', '50%'],
          avoidLabelOverlap: true,
          itemStyle: { borderColor: p.panel, borderWidth: 2, borderRadius: 4 },
          label: {
            show: true,
            position: 'center',
            formatter: () => `${total.toLocaleString('ko-KR')}\n합계`,
            color: p.text,
            fontSize: 17,
            fontWeight: 700,
            lineHeight: 22,
          },
          data: items.map((r, i) => ({
            name: r.title,
            value: r.count,
            itemStyle: { color: cols[i % cols.length] },
          })),
        }],
      };
    }, { fingerprint, mergeOnUpdate: true });
  }

  /* Compute representative centroid for a GeoJSON feature (for real observed markers only). */
  function featureCentroid(feature) {
    const geom = feature?.geometry;
    if (!geom) return null;
    const rings = geom.type === 'MultiPolygon'
      ? geom.coordinates.map(poly => poly[0])
      : geom.type === 'Polygon' ? [geom.coordinates[0]] : [];
    let bestRing = null;
    let bestLen = -1;
    for (const ring of rings) {
      if (Array.isArray(ring) && ring.length > bestLen) {
        bestLen = ring.length;
        bestRing = ring;
      }
    }
    if (!bestRing || !bestRing.length) return null;
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const pt of bestRing) {
      if (pt[0] < minX) minX = pt[0];
      if (pt[0] > maxX) maxX = pt[0];
      if (pt[1] < minY) minY = pt[1];
      if (pt[1] > maxY) maxY = pt[1];
    }
    return [(minX + maxX) / 2, (minY + maxY) / 2];
  }

  async function ensureWorldGeo() {
    if (worldGeoMeta) return worldGeoMeta;
    if (!worldGeoPromise) {
      worldGeoPromise = fetch('assets/world-countries-110m.json', { cache: 'force-cache' })
        .then(r => { if (!r.ok) throw new Error('map_load_failed'); return r.json(); })
        .then(geo => {
          const codeToName = new Map();
          const nameToCode = new Map();
          const codeToCoord = new Map();
          for (const feature of geo.features || []) {
            const code = feature.properties?.code;
            const name = feature.properties?.name;
            if (code && name) {
              codeToName.set(code, name);
              nameToCode.set(name, code);
              const coord = featureCentroid(feature);
              if (coord) codeToCoord.set(code, coord);
            }
          }
          if (window.echarts && !window.echarts.getMap('cloud_soc_world')) {
            window.echarts.registerMap('cloud_soc_world', geo);
          }
          worldGeoMeta = { geo, codeToName, nameToCode, codeToCoord };
          return worldGeoMeta;
        });
    }
    return worldGeoPromise;
  }

  /* Grounded Real-Data World Threat Map (NO synthetic arcs or invented locations). */
  async function renderWorldMap(container, geoData, { onSelectCountry } = {}) {
    if (!window.echarts || !container) return false;
    let meta;
    try {
      meta = await ensureWorldGeo();
    } catch {
      return false;
    }
    if (!container.isConnected) return false;

    const rows = Array.isArray(geoData?.countries) ? geoData.countries : [];
    const maxCount = Math.max(1, ...rows.map(r => Number(r.count) || 0));
    const mapSeriesData = rows
      .filter(r => r && r.country && Number(r.count) > 0)
      .map(r => ({
        name: meta.codeToName.get(r.country) || r.country,
        code: r.country,
        value: Number(r.count),
      }));

    const scatterData = mapSeriesData
      .map(item => {
        const coord = meta.codeToCoord.get(item.code);
        if (!coord) return null;
        return { name: item.name, code: item.code, value: [coord[0], coord[1], item.value] };
      })
      .filter(Boolean);

    const fingerprint = JSON.stringify({
      state: geoData?.state || '',
      total: geoData?.total ?? null,
      located: geoData?.located ?? null,
      c: mapSeriesData.map(item => [item.code, item.value]),
    });

    return renderChart(container, (p, { isUpdate } = {}) => ({
      animationDuration: 350,
      animationDurationUpdate: 220,
      tooltip: {
        trigger: 'item',
        renderMode: 'richText',
        confine: true,
        backgroundColor: p.tooltipBg,
        borderColor: p.tooltipBorder,
        textStyle: { color: p.text, fontSize: 12 },
        formatter: params => {
          const val = Array.isArray(params.value) ? params.value[2] : params.value;
          const count = Number.isFinite(val) ? Number(val).toLocaleString('ko-KR') + '건' : '관측 0건';
          const code = params.data?.code || meta.nameToCode.get(params.name) || '';
          return `${params.name}${code ? ' (' + code + ')' : ''}\n관측 접속: ${count}`;
        },
      },
      visualMap: mapSeriesData.length ? {
        min: 0,
        max: maxCount,
        left: 12,
        bottom: 10,
        itemWidth: 10,
        itemHeight: 72,
        text: ['높음', '낮음'],
        textStyle: { color: p.muted, fontSize: 10.5 },
        inRange: {
          color: p.dark
            ? ['#1b355c', '#2563eb', '#38bdf8']
            : ['#bfdbfe', '#3b82f6', '#1d4ed8'],
        },
      } : undefined,
      geo: isUpdate ? {
        itemStyle: {
          areaColor: p.mapLand,
          borderColor: p.mapBorder,
          borderWidth: 0.65,
        },
      } : {
        map: 'cloud_soc_world',
        roam: true,
        zoom: 1.15,
        scaleLimit: { min: 1, max: 6 },
        itemStyle: {
          areaColor: p.mapLand,
          borderColor: p.mapBorder,
          borderWidth: 0.65,
        },
        emphasis: {
          label: { show: false },
          itemStyle: { areaColor: p.mapHover },
        },
      },
      series: [
        {
          name: '국가별 관측 접속',
          type: 'map',
          geoIndex: 0,
          data: mapSeriesData,
        },
        {
          name: '관측 위치',
          type: 'effectScatter',
          coordinateSystem: 'geo',
          rippleEffect: { brushType: 'stroke', scale: 2.8, period: 5 },
          symbolSize: val => {
            const c = Array.isArray(val) ? Number(val[2]) || 0 : 0;
            return Math.max(7, Math.min(18, 6 + Math.sqrt(c / maxCount) * 12));
          },
          itemStyle: {
            color: p.dark ? '#f43f5e' : '#dc2626',
            shadowBlur: 8,
            shadowColor: p.dark ? 'rgba(244,63,94,0.55)' : 'rgba(220,38,38,0.35)',
          },
          data: scatterData,
        },
      ],
    }), {
      fingerprint,
      mergeOnUpdate: true,
      onClick: params => {
        if (!onSelectCountry) return;
        const code = params.data?.code || meta.nameToCode.get(params.name);
        if (code) onSelectCountry(code, params.name);
      },
    });
  }

  window.CloudSOCVisuals = {
    icon,
    palette,
    renderChart,
    renderSeries,
    renderBreakdown,
    renderWorldMap,
    rethemeAll,
    activeChartCount: () => { disposeStale(); return charts.size; },
  };
})();
