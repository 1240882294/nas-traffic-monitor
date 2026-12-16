'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const state = {
  range: '15m',
  tab: 'all',
  proto: 'all',
  scope: 'all',
  sort: 'last',
  q: '',
  paused: false,
  data: null,
  meta: null,
  hover: -1,
  loading: false,
  view: 'overview',
  summary: { period: 'day', key: '', data: null, loading: false },
  apps: {
    scope: 'all', days: 1, dir: 'all', selected: '',
    data: null, detail: null, history: null, loading: false,
  },
};

const WEEK = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];

/* 日期框的 min/max 随「按天 / 按月」切换，避免月份选择器拿到非法边界 */
function syncDateBounds() {
  const input = $('#sumDate');
  const ret = (state.meta && state.meta.retention) || {};
  if (!input || !ret.summary_days) return;
  const iso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const now = new Date();
  const first = new Date();
  first.setDate(first.getDate() - ret.summary_days);
  const month = state.summary.period === 'month';
  input.min = month ? iso(first).slice(0, 7) : iso(first);
  input.max = month ? iso(now).slice(0, 7) : iso(now);
  input.type = month ? 'month' : 'date';
  if (!input.value) input.value = month ? iso(now).slice(0, 7) : iso(now);
}

const RANGE_LABEL = { '15m': '近 15 分钟', '1h': '近 1 小时', '6h': '近 6 小时', '24h': '近 24 小时' };
const SCOPE_LABEL = { all: '全部网络', lan: '仅内网', wan: '仅公网' };
const PROTO_COLOR = { tcp: '#38bdf8', udp: '#a78bfa', icmp: '#fbbf24', other: '#64748b' };
const STATUS_TEXT = {
  active: '传输中', pending: '握手中', established: '已建立', closed: '已结束',
  reset: '被重置', refused: '被拒绝', blocked: '被拦截', timeout: '连接超时', 'no-reply': '无响应',
};

/* ------------------------------------------------------------------ utils */
function fmtBytes(n, digits) {
  n = Number(n) || 0;
  if (n < 1) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  const d = digits === undefined ? (n < 10 ? 2 : n < 100 ? 1 : 0) : digits;
  return n.toFixed(i === 0 ? 0 : d) + ' ' + units[i];
}

function fmtRate(bps) { return fmtBytes(bps, 1) + '/s'; }
function fmtNum(n) { return (Number(n) || 0).toLocaleString('zh-CN'); }

function fmtClock(ts) {
  const d = new Date(ts * 1000);
  const p = (x) => String(x).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}`;
}

function fmtDateTime(ts) {
  const d = new Date(ts * 1000);
  const p = (x) => String(x).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function relTime(ts) {
  const diff = Date.now() / 1000 - ts;
  if (diff < 3) return '刚刚';
  if (diff < 60) return `${Math.floor(diff)} 秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

function fmtDuration(sec) {
  sec = Math.max(0, Number(sec) || 0);
  if (sec < 60) return `${Math.round(sec)} 秒`;
  if (sec < 3600) return `${Math.floor(sec / 60)} 分 ${Math.round(sec % 60)} 秒`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时 ${Math.floor((sec % 3600) / 60)} 分`;
  return `${Math.floor(sec / 86400)} 天 ${Math.floor((sec % 86400) / 3600)} 小时`;
}

function isLan(ip) {
  if (!ip) return false;
  if (ip.includes(':')) return /^(fc|fd|fe80|::1)/i.test(ip) || ip === '::1';
  const p = ip.split('.').map(Number);
  if (p.length !== 4) return false;
  return p[0] === 10 || p[0] === 127 ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
}

function esc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function ipCell(ip, port, geo) {
  const lan = isLan(ip);
  const tag = `<span class="ip-tag ${lan ? 'lan' : 'wan'}">${lan ? '内网' : '公网'}</span>`;
  const p = port === null || port === undefined || port === 0 ? '' : `<span class="port">:${port}</span>`;
  return `<span class="ip-block"><span class="ip-line"><span class="ip clickable" data-ip="${esc(ip)}">${esc(ip)}${p}</span>${tag}</span>${geoLine(geo)}</span>`;
}

/* 归属地：内网地址已有「内网」标签，不再重复显示 */
function geoLine(geo, extraClass) {
  if (!geo || !geo.label || geo.kind === 'private') return '';
  const cls = 'ip-geo' + (extraClass ? ' ' + extraClass : '');
  return `<span class="${cls}" title="归属地：${esc(geo.label)}${geo.source === 'online' ? '（在线补查）' : ''}">${esc(geo.label)}</span>`;
}

function splitPoint(p) {
  const inbound = p.inbound || 0, outbound = p.outbound || 0;
  const lanIn = p.lan_in || 0, lanOut = p.lan_out || 0;
  if (state.scope === 'lan') return { in: lanIn, out: lanOut };
  if (state.scope === 'wan') return { in: Math.max(0, inbound - lanIn), out: Math.max(0, outbound - lanOut) };
  return { in: inbound, out: outbound };
}

function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove('show'), 2200);
}

/* ------------------------------------------------------------------ fetch */
async function fetchMeta() {
  try {
    const res = await fetch('/api/meta', { cache: 'no-store' });
    state.meta = await res.json();
    $('#nodeName').textContent = state.meta.node;
    $('#ifaceText').textContent = (state.meta.ifaces || []).join(', ') || '未选择网卡';
    $('#ver').textContent = 'v' + state.meta.version;
    const addr = Object.entries(state.meta.local_addrs || {})
      .map(([k, v]) => `${k}: ${v.join(' / ')}`).join(' · ');
    $('#footRight').textContent = addr ? `本机地址 ${addr}` : '';

    const ret = state.meta.retention || {};
    const detailH = ret.detail_hours || 48;
    $('#detailHours').textContent = detailH;
    $('#footDetail').textContent = detailH;
    if ($('#kpiDetail')) $('#kpiDetail').textContent = detailH;
    if ($('#sumTrace')) $('#sumTrace').textContent = detailH;
    if (ret.summary_days) {
      $('#sumDays').textContent = ret.summary_days;
      syncDateBounds();
    }
    const st = state.meta.storage || {};
    if (st.path && $('#capDb')) {
      const mb = (st.size || 0) / 1048576;
      $('#capDb').textContent = mb >= 1 ? mb.toFixed(1) + ' MB' : Math.round((st.size || 0) / 1024) + ' KB';
      $('#capDb').title = st.path + (st.oldest ? ` · 归档始于 ${st.oldest}` : '');
    }
  } catch (e) { /* 忽略 */ }
}

function setLive(mode) {
  const badge = $('#liveBadge');
  badge.classList.remove('paused', 'error');
  if (mode === 'error') {
    badge.classList.add('error');
    $('#liveText').textContent = '连接失败，重试中';
  } else if (mode === 'paused') {
    badge.classList.add('paused');
    $('#liveText').textContent = '已暂停';
  } else {
    $('#liveText').textContent = '实时监控';
  }
}

async function refresh() {
  if (state.loading) return;
  state.loading = true;
  const params = new URLSearchParams({
    range: state.range,
    tab: state.tab,
    proto: state.proto,
    scope: state.scope,
    q: state.q,
    order: state.sort,
    limit: '80',
  });
  try {
    const res = await fetch('/api/dashboard?' + params.toString(), { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    state.data = data;
    render(data);
    if (!state.paused) setLive('ok');
  } catch (e) {
    setLive('error');
  } finally {
    state.loading = false;
  }
}

/* ----------------------------------------------------------------- render */
function render(d) {
  const s = d.summary;
  $('#kpiIn').textContent = fmtBytes(s.in_bytes);
  $('#kpiOut').textContent = fmtBytes(s.out_bytes);
  $('#kpiConns').textContent = fmtNum(s.active_conns);
  $('#kpiWindowConns').textContent = fmtNum(s.window_conns);
  $('#kpiBlocked').textContent = fmtNum(s.blocked_24h);
  $('#kpiBlockedWin').textContent = fmtNum(s.blocked);
  $('#kpiLan').textContent = fmtBytes(s.lan_bytes);
  $('#lanIn').textContent = fmtBytes(s.lan_in);
  $('#lanOut').textContent = fmtBytes(s.lan_out);
  $('#rateIn').textContent = '↓ ' + fmtRate(s.rate_in);
  $('#rateOut').textContent = '↑ ' + fmtRate(s.rate_out);
  $('#todayIn').textContent = fmtBytes(s.today_in);
  $('#todayOut').textContent = fmtBytes(s.today_out);
  const rangeText = `${RANGE_LABEL[state.range] || ''}`;
  $('#rangeLabel1').textContent = rangeText;
  $('#rangeLabel2').textContent = rangeText;

  renderSeries(d.series || []);
  renderDonut(d.proto_split || []);
  renderBars('#topSrc', d.top_src || [], '入站', (it) => `${it.conns || 0} 个连接`);
  renderBars('#topDst', d.top_dst || [], '出站', (it) => `${it.conns || 0} 个连接`);
  renderBlockedBars(d.top_blocked || []);
  renderCapture(d);
  renderGeo(d.geo);
  renderSpark(d.series || []);
  renderTable(d);
  $('#blockedCount').textContent = fmtNum(s.blocked_24h);
}

function renderSeries(points) {
  const canvas = $('#trendCanvas');
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 600;
  const h = canvas.clientHeight || 260;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const pad = { l: 52, r: 10, t: 12, b: 24 };
  const iw = Math.max(10, w - pad.l - pad.r);
  const ih = Math.max(10, h - pad.t - pad.b);
  canvas._geom = { pad, iw, ih, n: points.length, w, h };

  ctx.font = '10px "SFMono-Regular", Consolas, monospace';
  ctx.textBaseline = 'middle';

  if (!points.length) {
    ctx.fillStyle = '#64748b';
    ctx.textAlign = 'center';
    ctx.font = '12px system-ui, sans-serif';
    ctx.fillText('正在等待流量…', w / 2, h / 2);
    $('#trendPeak').textContent = '峰值 —';
    return;
  }

  const values = points.map(splitPoint);
  let maxV = 1;
  values.forEach((v) => { maxV = Math.max(maxV, v.in, v.out); });
  const ymax = niceMax(maxV * 1.04);

  ctx.strokeStyle = 'rgba(148,163,184,0.10)';
  ctx.fillStyle = '#64748b';
  ctx.lineWidth = 1;
  ctx.textAlign = 'right';
  for (let i = 0; i <= 4; i++) {
    const y = Math.round(pad.t + ih - (ih * i) / 4) + 0.5;
    ctx.beginPath();
    ctx.moveTo(pad.l, y);
    ctx.lineTo(pad.l + iw, y);
    ctx.stroke();
    ctx.fillText(fmtBytes((ymax * i) / 4, 0), pad.l - 9, y);
  }

  const X = (i) => pad.l + (points.length === 1 ? iw / 2 : (iw * i) / (points.length - 1));
  const Y = (v) => pad.t + ih - ih * Math.min(1, (v || 0) / ymax);

  const ticks = Math.min(5, points.length);
  for (let i = 0; i < ticks; i++) {
    const idx = Math.round(((points.length - 1) * i) / Math.max(1, ticks - 1));
    ctx.textAlign = i === 0 ? 'left' : (i === ticks - 1 ? 'right' : 'center');
    ctx.fillText(fmtClock(points[idx].ts), X(idx), h - 9);
  }

  drawArea(ctx, values, 'in', '#22d3ee', X, Y, pad, ih);
  drawArea(ctx, values, 'out', '#a78bfa', X, Y, pad, ih);

  if (state.hover >= 0 && state.hover < points.length) {
    const v = values[state.hover];
    const x = X(state.hover);
    ctx.strokeStyle = 'rgba(226,232,240,0.22)';
    ctx.setLineDash([3, 3]);
    ctx.beginPath();
    ctx.moveTo(x, pad.t);
    ctx.lineTo(x, pad.t + ih);
    ctx.stroke();
    ctx.setLineDash([]);
    [[v.in, '#22d3ee'], [v.out, '#a78bfa']].forEach(([val, color]) => {
      ctx.beginPath();
      ctx.arc(x, Y(val), 3.2, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.strokeStyle = '#0b111c';
      ctx.lineWidth = 1.5;
      ctx.stroke();
    });
  }

  const peak = values.reduce((m, v) => Math.max(m, v.in, v.out), 0);
  $('#trendPeak').textContent = `峰值 ${fmtBytes(peak)} · ${SCOPE_LABEL[state.scope] || ''}`;
}

function drawArea(ctx, values, key, color, X, Y, pad, ih) {
  const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ih);
  grad.addColorStop(0, hexA(color, 0.26));
  grad.addColorStop(1, hexA(color, 0.01));
  ctx.beginPath();
  ctx.moveTo(X(0), pad.t + ih);
  values.forEach((v, i) => ctx.lineTo(X(i), Y(v[key])));
  ctx.lineTo(X(values.length - 1), pad.t + ih);
  ctx.closePath();
  ctx.fillStyle = grad;
  ctx.fill();

  ctx.beginPath();
  values.forEach((v, i) => {
    const x = X(i), y = Y(v[key]);
    i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.9;
  ctx.lineJoin = 'round';
  ctx.lineCap = 'round';
  ctx.stroke();
}

function renderSpark(points) {
  if (!points || points.length < 2) return;
  const tail = points.slice(-46).map(splitPoint);
  const max = Math.max(1, ...tail.map((p) => Math.max(p.in, p.out)));
  const build = (key) => tail.map((p, i) => {
    const x = 1 + (i / (tail.length - 1)) * 98;
    const y = 26 - Math.min(1, (p[key] || 0) / max) * 22;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const inEl = $('#sparkIn');
  const outEl = $('#sparkOut');
  if (inEl) inEl.setAttribute('points', build('in'));
  if (outEl) outEl.setAttribute('points', build('out'));
}

function hexA(hex, a) {
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  return `rgba(${r},${g},${b},${a})`;
}

function niceMax(v) {
  // 以 1024 为台阶取整，保证纵轴刻度落在整齐的 KB/MB/GB 上
  if (!isFinite(v) || v <= 0) return 1;
  const units = [1, 1024, 1048576, 1073741824, 1099511627776];
  let unit = 1;
  for (const u of units) {
    if (u <= v) unit = u;
  }
  const n = v / unit;
  const steps = [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10, 12, 16, 20, 25, 30, 40, 50, 60, 80, 100];
  const s = steps.find((x) => n <= x + 1e-9) || 100;
  return s * unit;
}

function renderDonut(items) {
  const canvas = $('#donutCanvas');
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 200;
  const h = canvas.clientHeight || 150;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const total = items.reduce((a, b) => a + (b.bytes || 0), 0);
  const cx = w / 2, cy = h / 2;
  const r = Math.min(w, h) / 2 - 6;
  const inner = r * 0.63;

  if (!total) {
    ctx.beginPath();
    ctx.arc(cx, cy, (r + inner) / 2, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(148,163,184,0.14)';
    ctx.lineWidth = r - inner;
    ctx.stroke();
    $('#donutTotal').textContent = '0 B';
  } else {
    let start = -Math.PI / 2;
    const gap = items.length > 1 ? 0.03 : 0;
    items.forEach((item) => {
      const frac = (item.bytes || 0) / total;
      const end = start + frac * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, (r + inner) / 2, start + gap / 2, Math.max(start + gap / 2, end - gap / 2));
      ctx.strokeStyle = PROTO_COLOR[item.proto] || PROTO_COLOR.other;
      ctx.lineWidth = r - inner;
      ctx.lineCap = 'butt';
      ctx.stroke();
      start = end;
    });
    $('#donutTotal').textContent = fmtBytes(total);
  }

  const legend = $('#protoLegend');
  if (!items.length) {
    legend.innerHTML = '<div class="empty small">暂无协议数据</div>';
    return;
  }
  legend.innerHTML = items.map((it) => {
    const pct = total ? ((it.bytes / total) * 100).toFixed(1) : '0.0';
    return `<div class="proto-row">
      <i style="background:${PROTO_COLOR[it.proto] || PROTO_COLOR.other}"></i>
      <span class="name">${esc((it.proto || '').toUpperCase())}</span>
      <span class="val">${fmtBytes(it.bytes)}</span>
      <span class="pct">${pct}%</span>
    </div>`;
  }).join('');
}

/* 协议 + 端口：让「谁在访问 / 访问的什么服务」在同一行看完。
   连接数也放在这一行右侧，这样没有归属地的内网 IP 不会多出一行空白。 */
function portsRow(it, subText) {
  const ports = it.port_list || [];
  const protos = it.protos || [];
  const sub = subText ? `<span class="bar-sub">${subText}</span>` : '';
  if (!ports.length && !protos.length) {
    return sub ? `<div class="bar-ports">${sub}</div>` : '';
  }
  const chips = protos.slice(0, 3)
    .map((p) => `<span class="pchip ${esc(p)}">${esc((p || '').toUpperCase())}</span>`).join('');
  const portChips = ports.map((p) => `<span class="port-chip">:${p}</span>`).join('');
  const rest = it.port_rest ? `<span class="port-chip more">+${it.port_rest}</span>` : '';
  return `<div class="bar-ports">${chips}${portChips}${rest}${sub}</div>`;
}

function renderBars(sel, items, kind, subFn) {
  const box = $(sel);
  if (!items || !items.length) {
    box.innerHTML = `<div class="empty small">暂无${kind}数据</div>`;
    return;
  }
  const max = Math.max(...items.map((i) => i.bytes || 0), 1);
  box.innerHTML = items.slice(0, 6).map((it) => {
    const w = Math.max(2, ((it.bytes || 0) / max) * 100);
    const geo = geoLine(it.geo);
    return `<div class="bar-item">
      <div class="bar-top">
        <span class="bar-ip" data-ip="${esc(it.ip)}">${esc(it.ip)}</span>
        <span class="bar-val">${fmtBytes(it.bytes)}</span>
        ${geo ? `<span class="bar-meta">${geo}</span>` : ''}
      </div>
      ${portsRow(it, subFn(it))}
      <div class="bar-track"><div class="bar-fill" style="width:${w.toFixed(1)}%"></div></div>
    </div>`;
  }).join('');
}

function renderBlockedBars(items) {
  const box = $('#topBlocked');
  if (!items || !items.length) {
    box.innerHTML = '<div class="empty small">暂无拦截记录</div>';
    return;
  }
  const max = Math.max(...items.map((i) => i.hits || 0), 1);
  box.innerHTML = items.slice(0, 6).map((it) => {
    const w = Math.max(2, ((it.hits || 0) / max) * 100);
    const ports = it.port_list || [];
    const rest = it.port_rest ? ` +${it.port_rest}` : '';
    const portText = ports.length ? ports.map((p) => ':' + p).join(' ') + rest : '端口未知';
    const portTitle = ports.length
      ? `被尝试端口：${ports.join(', ')}${it.port_rest ? ` 等 ${it.ports} 个` : ''}`
      : '未记录到端口';
    return `<div class="bar-item">
      <div class="bar-top">
        <span class="bar-ip" data-ip="${esc(it.ip)}">${esc(it.ip)}</span>
        <span class="bar-val">${fmtNum(it.hits)} 次</span>
        <span class="bar-meta">${geoLine(it.geo)}<span class="bar-sub ports" title="${esc(portTitle)}">${esc(portText)}</span></span>
      </div>
      <div class="bar-track"><div class="bar-fill bad" style="width:${w.toFixed(1)}%"></div></div>
    </div>`;
  }).join('');
}

function renderCapture(d) {
  const c = d.capture;
  $('#capIfaces').textContent = (c.ifaces || []).join(', ') || '—';
  $('#capPackets').textContent = fmtNum(c.captured);
  $('#capDrops').textContent = fmtNum(c.drops);
  $('#capTracked').textContent = fmtNum(c.tracked);
  $('#capUptime').textContent = fmtDuration(c.uptime);
  const badge = $('#captureBadge');
  if (!c.running) {
    badge.className = 'badge bad';
    badge.textContent = c.error ? '抓包失败' : '已停止';
  } else if (c.drops > 0 && c.captured > 0 && c.drops / (c.captured + c.drops) > 0.02) {
    badge.className = 'badge warn';
    badge.textContent = '有丢包';
  } else {
    badge.className = 'badge ok';
    badge.textContent = '运行中';
  }
}

/* ------------------------------------------------------------------ table */
function renderGeo(geo) {
  const el = $('#capGeo');
  if (!el) return;
  if (!geo || geo.enabled === false) {
    el.textContent = '已关闭';
    el.title = 'GEO_ENABLED=0';
    return;
  }
  if (geo.ready) {
    const mb = ((geo.size || 0) / 1048576).toFixed(1);
    el.textContent = `${geo.db || '离线库'} · ${mb} MB`;
  } else if (geo.downloading) {
    el.textContent = '正在下载…';
  } else if (geo.online) {
    el.textContent = '离线库缺失 · 在线补查';
  } else {
    el.textContent = '未加载';
  }
  const src = (geo.sources || [])
    .map((x) => `${x.name}${x.note ? `（${x.note}）` : ''} ${x.created || ''}`.trim())
    .join(' / ');
  el.title = [src || geo.path, geo.error, geo.created ? `数据日期 ${geo.created}` : '']
    .filter(Boolean).join(' · ');
}

const FLOW_HEAD = `<tr>
  <th>方向</th><th>访问方</th><th>目标</th><th>协议</th><th>服务</th>
  <th>状态</th><th class="num">↓ 流入</th><th class="num">↑ 流出</th>
  <th class="num">合计</th><th>最近活动</th>
</tr>`;

const BLOCK_HEAD = `<tr>
  <th>最后尝试</th><th>方向</th><th>对端 IP</th><th>端口</th><th>协议</th>
  <th>服务</th><th>原因</th><th class="num">次数</th>
</tr>`;

const DIR_META = {
  inbound: { cls: 'in', icon: '↓', label: '入站', text: '↓ 入站' },
  outbound: { cls: 'out', icon: '↑', label: '出站', text: '↑ 出站' },
};

/* 手机端把过长的原因压成短标签，避免一行被撑爆 */
function shortReason(reason) {
  if (!reason) return '被拦截';
  if (reason.includes('RST')) return '被拒绝';
  if (reason.includes('丢弃')) return '被丢弃';
  if (reason.includes('无响应')) return '无响应';
  return reason.length > 8 ? reason.slice(0, 8) + '…' : reason;
}

/* 排序项按视图切换：连接看流量，拦截看次数与端口 */
const SORT_OPTIONS = {
  flows: [['last', '最近活动'], ['bytes', '流量最大'], ['in', '流入最多'], ['out', '流出最多']],
  blocked: [['last', '最近尝试'], ['hits', '尝试次数'], ['port', '目标端口']],
};
let sortTab = '';

function syncSortOptions() {
  const key = state.tab === 'blocked' ? 'blocked' : 'flows';
  const list = SORT_OPTIONS[key];
  const sel = $('#sortSel');
  if (key !== sortTab) {
    sortTab = key;
    sel.innerHTML = list.map(([v, t]) => `<option value="${v}">${t}</option>`).join('');
  }
  if (!list.some(([v]) => v === state.sort)) state.sort = list[0][0];
  sel.value = state.sort;
}

function renderTable(d) {
  const head = $('#tableHead');
  const body = $('#tableBody');
  const isBlocked = state.tab === 'blocked';
  head.innerHTML = isBlocked ? BLOCK_HEAD : FLOW_HEAD;
  syncSortOptions();
  const hours = (state.meta && state.meta.retention && state.meta.retention.detail_hours) || 48;
  const stretch = $('#flowTable');
  if (stretch) stretch.dataset.view = isBlocked ? 'blocked' : 'flows';

  if (isBlocked) {
    const rows = d.blocked || [];
    if (!rows.length) {
      const hint = state.q
        ? `没有匹配 “${esc(state.q)}” 的拦截记录`
        : `最近 ${hours} 小时内没有检测到被丢弃或被拒绝的访问`;
      body.innerHTML = `<tr class="empty-row"><td colspan="8"><span class="big">${hint}</span>换个关键词，或清空搜索后再看</td></tr>`;
    } else {
      body.innerHTML = rows.map((b) => {
        const outbound = b.direction === 'outbound';
        const peer = b.peer_ip || (outbound ? b.dst_ip : b.src_ip) || '';
        const dir = outbound ? DIR_META.outbound : DIR_META.inbound;
        return `<tr>
        <td class="mono-time">${fmtDateTime(b.ts)}</td>
        <td><span class="dir ${dir.cls}"><i class="dir-ico">${dir.icon}</i><span class="dir-lbl">${dir.label}</span></span></td>
        <td>${ipCell(peer, 0, b.geo)}</td>
        <td class="port-cell">
          <span class="port-main"><span class="port-src">${b.src_port || 0} <span class="arrow">→</span> </span>${b.dst_port || 0}</span>
          <span class="port-side"><span class="ps-main">${esc((b.proto || '').toUpperCase())} · ${esc(b.service || '未知端口')}</span><em class="ps-reason">${esc(shortReason(b.reason))}</em></span>
        </td>
        <td><span class="proto ${esc(b.proto)}">${esc((b.proto || '').toUpperCase())}</span></td>
        <td><span class="svc">${esc(b.service || '未知')}</span></td>
        <td><span class="status ${b.reason && b.reason.includes('RST') ? 'refused' : 'blocked'}"><i></i>${esc(b.reason || '被拦截')}</span></td>
        <td class="num total">×${fmtNum(b.hits)}</td>
      </tr>`;
      }).join('');
    }
    $('#tableInfo').innerHTML = `共 <b>${fmtNum(rows.length)}</b> 条被拒记录（最近 ${hours} 小时）· 含入站与出站 · 可按 IP / 端口 / 服务搜索`;
    return;
  }

  const rows = d.flows || [];
  if (!rows.length) {
    const msg = state.q ? `没有匹配 “${esc(state.q)}” 的连接` : '当前筛选条件下没有连接记录';
    body.innerHTML = `<tr class="empty-row"><td colspan="10"><span class="big">${msg}</span>切换时间范围、网络范围或清空搜索试试</td></tr>`;
  } else {
    body.innerHTML = rows.map((f) => {
      const dir = DIR_META[f.direction] || DIR_META.inbound;
      const statusCls = f.status || 'closed';
      const inCls = f.bytes_in ? 'num in' : 'num zero';
      const outCls = f.bytes_out ? 'num out' : 'num zero';
      return `<tr>
        <td><span class="dir ${dir.cls}">${dir.text}</span></td>
        <td>${ipCell(f.client_ip, f.client_port, f.client_geo)}</td>
        <td><span class="arrow">→</span> ${ipCell(f.server_ip, f.server_port, f.server_geo)}</td>
        <td><span class="proto ${esc(f.proto)}">${esc((f.proto || '').toUpperCase())}</span></td>
        <td><span class="svc">${esc(f.service || '未知端口')}</span></td>
        <td><span class="status ${esc(statusCls)}"><i></i>${esc(STATUS_TEXT[f.status] || f.status_label || f.status)}</span></td>
        <td class="${inCls}">${f.bytes_in ? fmtBytes(f.bytes_in) : '—'}</td>
        <td class="${outCls}">${f.bytes_out ? fmtBytes(f.bytes_out) : '—'}</td>
        <td class="num total">${fmtBytes(f.bytes_total)}</td>
        <td class="muted">${relTime(f.last_seen)}</td>
      </tr>`;
    }).join('');
  }
  $('#tableInfo').innerHTML = `显示 <b>${fmtNum(rows.length)}</b> 条连接 · 当前条件共 <b>${fmtNum(d.summary.window_conns)}</b> 条 · ${SCOPE_LABEL[state.scope] || ''}`;
}

/* ---------------------------------------------------------------- summary */
async function refreshSummary() {
  if (state.summary.loading) return;
  state.summary.loading = true;
  const p = new URLSearchParams({ period: state.summary.period, limit: '400' });
  try {
    const res = await fetch('/api/summary?' + p.toString(), { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    renderSummary(await res.json());
  } catch (e) {
    $('#sumInfo').textContent = '汇总加载失败，稍后自动重试';
  } finally {
    state.summary.loading = false;
  }
}

function renderSummary(d) {
  state.summary.data = d;
  const rows = d.rows || [];
  const ret = d.retention || {};
  const detailH = ret.detail_hours || 48;
  if (ret.summary_days) {
    $('#sumDays').textContent = ret.summary_days;
  }
  $('#detailHours').textContent = detailH;
  $('#footDetail').textContent = detailH;
  if ($('#kpiDetail')) $('#kpiDetail').textContent = detailH;
  if ($('#sumTrace')) $('#sumTrace').textContent = detailH;

  if (!rows.length) {
    $('#sumBody').innerHTML = `<tr><td colspan="7"><div class="empty small">还没有汇总记录，产生流量后这里会自动按天归档</div></td></tr>`;
    $('#sumStrip').innerHTML = '<div class="empty small">暂无汇总数据</div>';
    $('#sumInfo').textContent = '—';
    return;
  }

  const known = rows.some((r) => r.key === state.summary.key);
  if (!known) state.summary.key = rows[0].key;

  const maxV = Math.max(1, ...rows.map((r) => Math.max(r.inbound, r.outbound)));
  $('#sumBody').innerHTML = rows.map((r) => {
    const sel = r.key === state.summary.key;
    const isDay = d.period === 'day';
    const main = isDay ? r.key.slice(5) : r.key;
    const sub = isDay ? WEEK[new Date(r.key + 'T00:00:00').getDay()] : '月汇总';
    const total = r.total || 0;
    const splitIn = total ? (r.inbound / total) * 100 : 0;
    const lan = (r.lan_in || 0) + (r.lan_out || 0);
    return `<tr data-key="${esc(r.key)}" class="${sel ? 'sel' : ''}${isDay && r.detail === false ? ' dim' : ''}">
      <td class="day"><b>${esc(main)}</b><span>${sub}</span></td>
      <td class="num"><span class="v ${r.inbound ? 'in' : 'zero'}">${r.inbound ? fmtBytes(r.inbound) : '—'}</span></td>
      <td class="num"><span class="v ${r.outbound ? 'out' : 'zero'}">${r.outbound ? fmtBytes(r.outbound) : '—'}</span></td>
      <td class="num"><span class="v">${total ? fmtBytes(total) : '—'}</span>
        <span class="sum-split"><i class="in" style="width:${splitIn.toFixed(1)}%"></i><i class="out" style="width:${(100 - splitIn).toFixed(1)}%"></i></span></td>
      <td class="num"><span class="v ${lan ? '' : 'zero'}">${lan ? fmtBytes(lan) : '—'}</span></td>
      <td class="num"><span class="muted-num">${fmtNum(r.conns)}</span></td>
      <td class="num"><span class="${r.blocked ? 'bad-num' : 'muted-num'}">${fmtNum(r.blocked)}</span></td>
    </tr>`;
  }).join('');

  const sel = rows.find((r) => r.key === state.summary.key) || rows[0];
  renderSumStrip(sel, d);
  const newest = rows[0].key;
  const oldest = rows[rows.length - 1].key;
  $('#sumInfo').innerHTML = `共 <b>${fmtNum(rows.length)}</b> ${d.period === 'day' ? '天' : '个月'} ·
    区间合计 <b>${fmtBytes((d.totals || {}).total || 0)}</b> ·
    <b>${esc(oldest)}</b> 至 <b>${esc(newest)}</b>`;
}

function renderSumStrip(r, d) {
  if (!r) return;
  const total = r.total || 1;
  const parts = [['tcp', r.tcp || 0], ['udp', r.udp || 0], ['icmp', r.icmp || 0], ['other', r.other || 0]]
    .filter((p) => p[1] > 0);
  const segs = parts.map(([k, v]) =>
    `<i class="${k}" style="width:${((v / total) * 100).toFixed(2)}%"></i>`).join('');
  const legend = parts.map(([k, v]) =>
    `<span><i style="background:${PROTO_COLOR[k] || PROTO_COLOR.other}"></i>${k.toUpperCase()} ${fmtBytes(v)}</span>`).join('');

  const isDay = d.period === 'day';
  const traceable = isDay && r.detail !== false;
  const detailH = (d.retention && d.retention.detail_hours) || 48;
  const sub = isDay
    ? `${WEEK[new Date(r.key + 'T00:00:00').getDay()]} · ${traceable ? '明细可追溯' : `明细已滚出 ${detailH} 小时窗口`}`
    : '月度汇总 · 该月全部流量';

  $('#sumStrip').innerHTML = `
    <div class="sum-key">
      <b>${esc(r.key)}</b>
      <span class="${traceable ? 'tag-detail' : ''}">${esc(sub)}</span>
    </div>
    <div class="sum-nums">
      <div><span class="lbl in">入站</span><b>${fmtBytes(r.inbound)}</b></div>
      <div><span class="lbl out">出站</span><b>${fmtBytes(r.outbound)}</b></div>
      <div><span class="lbl">合计</span><b>${fmtBytes(r.total)}</b></div>
      <div><span class="lbl lan">内网</span><b>${fmtBytes((r.lan_in || 0) + (r.lan_out || 0))}</b></div>
    </div>
    <div class="sum-side">
      <div class="proto-mini">${segs || '<i class="other" style="width:100%;opacity:.25"></i>'}</div>
      <div class="proto-legend-mini">${legend || '<span>暂无协议数据</span>'}</div>
      <div class="sum-meta">连接 <b>${fmtNum(r.conns)}</b> 条 · 拦截 <b>${fmtNum(r.blocked)}</b> 次</div>
    </div>`;
}

function pickSumRow(key, scroll) {
  const d = state.summary.data;
  if (!d) return;
  const row = (d.rows || []).find((r) => r.key === key);
  if (!row) {
    toast(`没有 ${key} 的记录，可能已超出 ${(d.retention || {}).summary_days || 90} 天保留期`);
    return;
  }
  state.summary.key = key;
  renderSummary(d);
  if (scroll) {
    const el = $(`#sumBody tr[data-key="${key}"]`);
    if (el) el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
}

/* ----------------------------------------------------------------- events */
function bindEvents() {
  // 顶层视图切换：总览 / 应用流量
  $('#viewTabs').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (!btn) return;
    switchView(btn.dataset.view);
  });

  $('#appScopeSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-scope]');
    if (!btn) return;
    $$('#appScopeSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.apps.scope = btn.dataset.scope;
    refreshApps();
  });
  $('#appDaysSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-days]');
    if (!btn) return;
    $$('#appDaysSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.apps.days = Number(btn.dataset.days);
    refreshApps();
  });
  $('#appDirSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-dir]');
    if (!btn) return;
    $$('#appDirSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.apps.dir = btn.dataset.dir;
    refreshAppDetail();
  });
  $('#appList').addEventListener('click', (e) => {
    const item = e.target.closest('.app-item');
    if (!item) return;
    state.apps.selected = item.dataset.ip || '';
    $$('#appList .app-item').forEach((b) => b.classList.toggle('on', b === item));
    refreshAppDetail();
    refreshAppHistory();
  });
  $('#aliasAddBtn').addEventListener('click', () => openAliasDialog());
  $('#aliasList').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const row = btn.closest('.alias-row');
    const ip = row && row.dataset.ip;
    if (!ip) return;
    if (btn.dataset.act === 'edit') {
      const nameEl = $('.al-name', row);
      openAliasDialog(ip, nameEl ? nameEl.textContent : '');
    } else if (btn.dataset.act === 'del') {
      deleteAlias(ip);
    }
  });

  $('#rangeSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-range]');
    if (!btn) return;
    $$('#rangeSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.range = btn.dataset.range;
    state.hover = -1;
    refresh();
  });

  $('#scopeSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-scope]');
    if (!btn) return;
    $$('#scopeSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.scope = btn.dataset.scope;
    if (state.tab === 'blocked' && state.scope === 'lan') {
      state.tab = 'all';
      $$('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === 'all'));
    }
    state.hover = -1;
    refresh();
  });

  $('#tabs').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-tab]');
    if (!btn) return;
    $$('#tabs button').forEach((b) => b.classList.toggle('on', b === btn));
    state.tab = btn.dataset.tab;
    syncSortOptions();   // 先切排序项，避免用上一个视图的排序值发请求
    try { history.replaceState(null, '', '#' + state.tab); } catch (err) { /* noop */ }
    refresh();
  });

  $('#protoSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-proto]');
    if (!btn) return;
    $$('#protoSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.proto = btn.dataset.proto;
    refresh();
  });

  $('#sortSel').addEventListener('change', (e) => {
    state.sort = e.target.value;
    refresh();
  });

  let timer = null;
  $('#searchInput').addEventListener('input', (e) => {
    clearTimeout(timer);
    const v = e.target.value.trim();
    timer = setTimeout(() => { state.q = v; refresh(); }, 320);
  });

  $('#pauseBtn').addEventListener('click', () => {
    state.paused = !state.paused;
    $('#pauseBtn').textContent = state.paused ? '继续' : '暂停';
    setLive(state.paused ? 'paused' : 'ok');
  });

  $('#periodSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-period]');
    if (!btn || btn.dataset.period === state.summary.period) return;
    $$('#periodSeg button').forEach((b) => b.classList.toggle('on', b === btn));
    state.summary.period = btn.dataset.period;
    state.summary.key = '';
    $('#sumDate').value = '';
    syncDateBounds();
    refreshSummary();
  });

  $('#sumDate').addEventListener('change', (e) => {
    const v = e.target.value;
    if (!v) return;
    pickSumRow(state.summary.period === 'month' ? v.slice(0, 7) : v, true);
  });

  $('#sumBody').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-key]');
    if (tr) pickSumRow(tr.dataset.key, false);
  });

  $('#sumExport').addEventListener('click', () => {
    const p = new URLSearchParams({ tab: 'summary', period: state.summary.period });
    window.location.href = '/api/export.csv?' + p.toString();
    toast('正在导出汇总表');
  });

  $('#exportBtn').addEventListener('click', () => {
    const p = new URLSearchParams({
      range: state.range,
      tab: state.tab,
      scope: state.scope,
      q: state.q,
      direction: state.tab === 'inbound' || state.tab === 'outbound' ? state.tab : 'all',
    });
    window.location.href = '/api/export.csv?' + p.toString();
    toast('正在导出当前筛选结果');
  });

  document.addEventListener('click', (e) => {
    const ip = e.target.closest('[data-ip]');
    if (!ip) return;
    const value = ip.dataset.ip;
    state.q = value;
    $('#searchInput').value = value;
    // 在「被拦截」里点来源 IP，就留在被拦截里继续追这个 IP，不再跳走
    if (state.tab === 'inbound' || state.tab === 'outbound') {
      state.tab = 'all';
      $$('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === 'all'));
    }
    refresh();
    toast(`已按 IP ${value} 筛选`);
  });

  const canvas = $('#trendCanvas');
  canvas.addEventListener('mousemove', (e) => {
    const geom = canvas._geom;
    if (!geom || !geom.n) return;
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const ratio = Math.max(0, Math.min(1, (x - geom.pad.l) / geom.iw));
    const idx = Math.round(ratio * (geom.n - 1));
    if (idx === state.hover) return;
    state.hover = idx;
    renderSeries(state.data ? state.data.series : []);
    showTip(idx, e.clientX - rect.left, rect);
  });
  canvas.addEventListener('mouseleave', () => {
    state.hover = -1;
    $('#chartTip').style.opacity = 0;
    renderSeries(state.data ? state.data.series : []);
  });

  window.addEventListener('resize', () => {
    if (!state.data) return;
    renderSeries(state.data.series || []);
    renderDonut(state.data.proto_split || []);
  });
}

function showTip(idx, left, rect) {
  const points = (state.data && state.data.series) || [];
  const p = points[idx];
  if (!p) return;
  const v = splitPoint(p);
  const tip = $('#chartTip');
  tip.innerHTML = `<div class="t">${fmtClock(p.ts)} · ${SCOPE_LABEL[state.scope]}</div>
    <div class="row"><span style="color:#22d3ee">入站</span><b>${fmtBytes(v.in)}</b></div>
    <div class="row"><span style="color:#a78bfa">出站</span><b>${fmtBytes(v.out)}</b></div>`;
  const clampX = Math.max(90, Math.min(rect.width - 90, left));
  tip.style.left = clampX + 'px';
  tip.style.top = '8px';
  tip.style.opacity = 1;
}

/* ================================================================== 应用流量 */
const APP_KIND_LABEL = { nas: 'NAS', container: '容器', alias: '自定义', unknown: 'IP' };
const APP_KIND_ICON = { nas: 'NAS', container: 'DCK', alias: '✎', unknown: 'IP' };

function switchView(view) {
  state.view = view;
  $$('#viewTabs button').forEach((b) => b.classList.toggle('on', b.dataset.view === view));
  $('#overviewView').hidden = view !== 'overview';
  $('#appsView').hidden = view !== 'apps';
  if (view === 'apps') {
    refreshApps();
  } else {
    // 从应用页返回时恢复 2 秒总览刷新
    setLive(state.paused ? 'paused' : 'ok');
  }
}

async function refreshApps() {
  const A = state.apps;
  if (A.loading) return;
  A.loading = true;
  const p = new URLSearchParams({ scope: A.scope, days: String(A.days) });
  try {
    const res = await fetch('/api/apps?' + p.toString(), { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const d = await res.json();
    A.data = d;
    renderIdentityBar(d);
    renderAppList(d);
    renderAliases(d.aliases || []);
    // 自动选中第一个应用
    const apps = d.apps || [];
    if (!A.selected || !apps.some((a) => a.ip === A.selected)) {
      A.selected = apps.length ? apps[0].ip : '';
      $$('#appList .app-item').forEach((b) => b.classList.toggle('on', b.dataset.ip === A.selected));
    }
    if (A.selected) { refreshAppDetail(); refreshAppHistory(); }
    else { clearAppDetail(); }
  } catch (e) {
    $('#appList').innerHTML = '<div class="empty small">应用流量加载失败，稍后自动重试</div>';
  } finally {
    A.loading = false;
  }
}

function renderIdentityBar(d) {
  const idn = d.identity || {};
  const dock = idn.docker || {};
  const enabled = d.apps && idn;
  const dockOk = dock.ok;
  const cont = dock.containers || 0;
  $('#appIdentityBar').innerHTML = `
    <div class="id-chip ${dockOk ? 'ok' : 'off'}"><span class="dot"></span>
      Docker 自动识别 <b>${dockOk ? '已连接' : '未启用'}</b>
      <span class="muted">${dockOk ? `${cont} 个容器` : (dock.error || '未挂载 docker.sock')}</span></div>
    <div class="id-chip"><span class="dot"></span>本机地址 <b>${(idn.local_ips || []).length}</b> 个</div>
    <div class="id-chip"><span class="dot"></span>账本保留 <b>${d.history_days || 7}</b> 天（自动覆盖）</div>`;
}

function renderAppList(d) {
  const apps = d.apps || [];
  $('#appCount').textContent = apps.length + ' 个应用';
  if (!apps.length) {
    $('#appList').innerHTML = '<div class="empty small">暂无应用流量，产生流量后自动出现</div>';
    return;
  }
  $('#appList').innerHTML = apps.map((a) => {
    const kind = a.kind || 'unknown';
    const rate = (a.rate_in || 0) + (a.rate_out || 0);
    return `<div class="app-item kind-${esc(kind)} ${a.ip === state.apps.selected ? 'on' : ''}" data-ip="${esc(a.ip)}">
      <div class="ai-top">
        <div class="ai-icon">${APP_KIND_ICON[kind] || 'IP'}</div>
        <div style="min-width:0">
          <div class="ai-name">${esc(a.name)}</div>
          <div class="ai-image">${esc(a.image || APP_KIND_LABEL[kind] || '')}</div>
        </div>
      </div>
      <div class="ai-total">${fmtBytes(a.bytes_total)}</div>
      <div class="ai-rate"><span class="in">↓${fmtRate(a.rate_in)}</span> <span class="out">↑${fmtRate(a.rate_out)}</span></div>
      <div class="ai-meta"><span>${a.peers || 0} 个对端</span><span>入 ${fmtBytes(a.bytes_in)}</span><span>出 ${fmtBytes(a.bytes_out)}</span>${a.custom ? '<span style="color:var(--ok)">已改名</span>' : ''}</div>
    </div>`;
  }).join('');
}

async function refreshAppDetail() {
  const A = state.apps;
  if (!A.selected) return;
  const p = new URLSearchParams({
    ip: A.selected, scope: A.scope, dir: A.dir,
    days: String(A.days), limit: '200',
  });
  try {
    const res = await fetch('/api/app-detail?' + p.toString(), { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    A.detail = await res.json();
    renderAppDetail(A.detail);
  } catch (e) {
    $('#appPeerBody').innerHTML = '<tr><td colspan="7"><div class="empty small">明细加载失败</div></td></tr>';
  }
}

function renderAppDetail(d) {
  const app = d.app || {};
  $('#appDetailTitle').textContent = app.name || d.ip || '应用明细';
  $('#appDetailSub').textContent = `${d.ip || ''}${app.image ? ' · ' + app.image : ''} · ${APP_KIND_LABEL[app.kind] || ''} · ${d.scope === 'wan' ? '仅公网' : d.scope === 'lan' ? '仅内网' : '全部网络'}`;
  const peers = d.peers || [];
  if (!peers.length) {
    $('#appPeerBody').innerHTML = '<tr><td colspan="7"><div class="empty small">该应用在此条件下暂无明细</div></td></tr>';
    return;
  }
  $('#appPeerBody').innerHTML = peers.map((r) => {
    const inbound = r.direction === 'inbound';
    return `<tr>
      <td class="muted">${esc(app.name || d.ip || '本机')}</td>
      <td><span class="peer-name">${esc(r.peer_name)}</span><br><span class="peer-ip">${esc(r.peer_ip)}</span></td>
      <td><span class="svc">${esc(r.service || r.port || '—')}</span>${r.port ? `<span class="port">:${r.port}</span>` : ''}</td>
      <td><span class="proto ${esc(r.proto)}">${esc((r.proto || '').toUpperCase())}</span></td>
      <td><span class="dir-tag ${inbound ? 'in' : 'out'}">${inbound ? '入站' : '出站'}</span></td>
      <td class="num total"><b>${fmtBytes(r.bytes)}</b><br><span class="muted">${fmtNum(r.pkts)} 包</span></td>
      <td class="muted">${relTime(r.last_seen)}</td>
    </tr>`;
  }).join('');
}

function clearAppDetail() {
  $('#appDetailTitle').textContent = 'IP 对实时明细';
  $('#appDetailSub').textContent = '选择一个应用';
  $('#appPeerBody').innerHTML = '<tr><td colspan="7"><div class="empty small">点选左侧应用查看明细</div></td></tr>';
  $('#appHistCanvas').getContext('2d').clearRect(0, 0, $('#appHistCanvas').width, $('#appHistCanvas').height);
}

async function refreshAppHistory() {
  const A = state.apps;
  const p = new URLSearchParams({
    ip: A.selected, scope: A.scope, days: '7',
  });
  try {
    const res = await fetch('/api/app-history?' + p.toString(), { cache: 'no-store' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    A.history = await res.json();
    renderAppHistory(A.history);
  } catch (e) { /* 忽略 */ }
}

function renderAppHistory(d) {
  const canvas = $('#appHistCanvas');
  const rows = d.rows || [];
  const wrap = canvas.parentElement;
  const dpr = window.devicePixelRatio || 1;
  const w = wrap.clientWidth, h = wrap.clientHeight;
  canvas.width = w * dpr; canvas.height = h * dpr;
  canvas.style.width = w + 'px'; canvas.style.height = h + 'px';
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);
  $('#appHistSub').textContent = d.ip ? `${d.ip} · 按自然天滚动，保留 ${d.history_days || 7} 天` : `全部应用 · 保留 ${d.history_days || 7} 天`;

  const pad = { l: 44, r: 12, t: 14, b: 24 };
  const iw = Math.max(10, w - pad.l - pad.r), ih = Math.max(10, h - pad.t - pad.b);
  const maxV = Math.max(1, ...rows.map((r) => Math.max(r.bytes_in || 0, r.bytes_out || 0)));
  // 网格 + Y 轴
  ctx.strokeStyle = 'rgba(148,163,184,.10)'; ctx.fillStyle = '#8a9ab3';
  ctx.font = '10px ' + getComputedStyle(document.body).fontFamily;
  ctx.textAlign = 'right';
  for (let i = 0; i <= 3; i++) {
    const y = pad.t + ih - (ih * i / 3);
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(pad.l + iw, y); ctx.stroke();
    ctx.fillText(fmtBytes(maxV * i / 3, 0), pad.l - 6, y + 3);
  }
  if (!rows.length) {
    ctx.fillStyle = '#64748b'; ctx.textAlign = 'center';
    ctx.fillText('暂无历史数据', pad.l + iw / 2, pad.t + ih / 2);
    return;
  }
  const xAt = (i) => pad.l + (rows.length === 1 ? iw / 2 : iw * i / (rows.length - 1));
  const yAt = (v) => pad.t + ih - ih * (v / maxV);
  // 折线
  const draw = (key, color) => {
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.beginPath();
    rows.forEach((r, i) => {
      const x = xAt(i), y = yAt(r[key] || 0);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
    rows.forEach((r, i) => {
      ctx.fillStyle = color; ctx.beginPath();
      ctx.arc(xAt(i), yAt(r[key] || 0), 2.5, 0, Math.PI * 2); ctx.fill();
    });
  };
  draw('bytes_in', '#22d3ee');
  draw('bytes_out', '#a78bfa');
  // X 轴日期
  ctx.fillStyle = '#8a9ab3'; ctx.textAlign = 'center';
  rows.forEach((r, i) => {
    const label = (r.day || '').slice(5);
    ctx.fillText(label, xAt(i), h - 6);
  });
}

/* -------------------------------------------------------------- 别名管理 */
function renderAliases(aliases) {
  if (!aliases.length) {
    $('#aliasList').innerHTML = '<div class="empty small">暂无手动别名 · 识别不到的容器可在这里命名</div>';
    return;
  }
  $('#aliasList').innerHTML = aliases.map((a) => `
    <div class="alias-row" data-ip="${esc(a.ip)}">
      <span class="al-ip">${esc(a.ip)}</span>
      <span class="al-name">${esc(a.name)}</span>
      <span class="al-note">${esc(a.note || '')}</span>
      <span class="al-act">
        <button class="mini-btn" data-act="edit">改名</button>
        <button class="mini-btn danger" data-act="del">删除</button>
      </span>
    </div>`).join('');
}

function openAliasDialog(ip, currentName) {
  if (ip) {
    // 修改已有别名
    const name = window.prompt(`给 ${ip} 重命名：`, currentName || '');
    if (name === null) return;
    if (!name.trim()) { toast('名称不能为空'); return; }
    saveAlias(ip, name.trim());
  } else {
    // 新增别名：先填 IP，再填名称
    const targetIp = window.prompt('输入要命名的 IP（容器 IP 或任意对端 IP）：', '');
    if (targetIp === null || !targetIp.trim()) return;
    const name = window.prompt(`把 ${targetIp.trim()} 命名为：`, '');
    if (name === null || !name.trim()) return;
    saveAlias(targetIp.trim(), name.trim());
  }
}

async function saveAlias(ip, name) {
  try {
    const res = await fetch('/api/alias', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, name }),
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    toast(`已把 ${ip} 命名为 ${name}`);
    state.apps.selected = ip;
    refreshApps();
  } catch (e) { toast('保存失败'); }
}

async function deleteAlias(ip) {
  if (!window.confirm(`删除 ${ip} 的别名？`)) return;
  try {
    await fetch('/api/alias?ip=' + encodeURIComponent(ip), { method: 'DELETE' });
    toast('已删除别名 ' + ip);
    refreshApps();
  } catch (e) { toast('删除失败'); }
}

/* -------------------------------------------------------------------- init */
function readUrlState() {
  const q = new URLSearchParams(location.search);
  const tab = q.get('tab') || (location.hash || '').replace('#', '');
  if (['all', 'inbound', 'outbound', 'blocked'].includes(tab)) state.tab = tab;
  const r = q.get('range');
  if (RANGE_LABEL[r]) state.range = r;
  const sc = q.get('scope');
  if (['all', 'lan', 'wan'].includes(sc)) state.scope = sc;
  $$('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === state.tab));
  $$('#rangeSeg button').forEach((b) => b.classList.toggle('on', b.dataset.range === state.range));
  $$('#scopeSeg button').forEach((b) => b.classList.toggle('on', b.dataset.scope === state.scope));
}

(async function init() {
  readUrlState();
  bindEvents();
  await fetchMeta();
  await Promise.all([refresh(), refreshSummary()]);
  setInterval(() => {
    if (state.paused) return;
    if (state.view === 'apps') refreshApps();
    else refresh();
  }, 2000);
  setInterval(() => { if (!state.paused) refreshSummary(); }, 30000);
})();
