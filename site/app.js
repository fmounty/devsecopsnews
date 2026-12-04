// DevSecOps Wire front end. No framework, no dependencies, no third-party requests.
// All feed text is inserted with textContent (never innerHTML) and links are
// restricted to http(s), so a hostile feed can't inject markup or script.

const PAGE = 40;
const STORE_KEY = 'dsw-stack';

const state = {
  news: [], kev: [], kevTotal: 0, advisories: [], taxonomy: { topics: {}, stack: {} }, status: null,
  generatedAt: null,
  view: 'news', topic: null, q: '', onlyMine: false, limit: PAGE,
  stack: new Set(loadStack()),
};

// ---------- helpers ----------

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k === 'href') el.setAttribute('href', safeUrl(v));
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function safeUrl(u) {
  if (typeof u !== 'string') return '#';
  if (u.startsWith('#') || u.startsWith('./') || /^[a-z0-9-]+\.(xml|json|html)$/i.test(u) || u.startsWith('feeds/')) return u;
  try {
    const url = new URL(u);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '#';
  } catch { return '#'; }
}

const ext = (href, props = {}, ...kids) => h('a', { href, target: '_blank', rel: 'noopener noreferrer', ...props }, ...kids);

function loadStack() {
  try { return JSON.parse(localStorage.getItem(STORE_KEY) || '[]'); } catch { return []; }
}
function saveStack() {
  try { localStorage.setItem(STORE_KEY, JSON.stringify([...state.stack])); } catch { /* storage unavailable */ }
}

const isMine = (stackList) => state.stack.size > 0 && (stackList || []).some((s) => state.stack.has(s));

function matchesQuery(fields) {
  if (!state.q) return true;
  const hay = fields.filter(Boolean).join(' ').toLowerCase();
  return state.q.toLowerCase().split(/\s+/).every((term) => hay.includes(term));
}

const timeFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
const dayFmt = new Intl.DateTimeFormat(undefined, { weekday: 'short', day: 'numeric', month: 'short' });
const dateFmt = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

function dayLabel(d) {
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const that = new Date(d); that.setHours(0, 0, 0, 0);
  const diff = Math.round((today - that) / 86400000);
  if (diff === 0) return 'Today';
  if (diff === 1) return 'Yesterday';
  return dayFmt.format(d);
}

function ago(iso) {
  const mins = Math.round((Date.now() - new Date(iso)) / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 48) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}

function shortDate(s) {
  if (!s) return '';
  const d = new Date(s.length === 10 ? `${s}T00:00:00` : s);
  return Number.isNaN(d.getTime()) ? s : dateFmt.format(d);
}

const vendorProduct = (v) => (v.product || '').toLowerCase().startsWith((v.vendor || '').toLowerCase()) ? v.product : `${v.vendor} ${v.product}`;

// "OpenSSL releases" + "OpenSSL 3.5.10" -> "OpenSSL 3.5.10"; "Semgrep releases" + "Release v1.188.0" -> "Semgrep v1.188.0"
function releaseName(it) {
  const tool = it.sourceName.replace(/ releases$/i, '');
  const title = it.title.replace(/^release[\s:-]+/i, '').trim();
  return title.toLowerCase().startsWith(tool.toLowerCase()) ? title : `${tool} ${title}`;
}

const nvd = (cve) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;

// ---------- data ----------

async function getJson(path) {
  const res = await fetch(path, { cache: 'no-cache' });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json();
}

async function load() {
  const [news, kev, adv, tax, status] = await Promise.all([
    getJson('data/news.json'), getJson('data/kev.json'), getJson('data/advisories.json'),
    getJson('data/taxonomy.json'), getJson('data/status.json').catch(() => null),
  ]);
  state.news = news.items || [];
  state.generatedAt = news.generatedAt;
  state.kev = kev.items || [];
  state.kevTotal = kev.total || 0;
  state.advisories = adv.items || [];
  state.taxonomy = tax;
  state.status = status;
}

// ---------- routing ----------

function readRoute() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, qs] = raw.split('?');
  const params = new URLSearchParams(qs || '');
  const views = { '': 'news', exploited: 'exploited', advisories: 'advisories', releases: 'releases', sources: 'sources' };
  state.view = views[path] ?? 'news';
  state.topic = params.get('topic');
  if (state.topic && !state.taxonomy.topics[state.topic]) state.topic = null;
  state.limit = PAGE;
}

function setTopic(topic) {
  const base = '#/';
  history.replaceState(null, '', topic ? `${base}?topic=${encodeURIComponent(topic)}` : base);
  state.topic = topic;
  state.limit = PAGE;
  render();
}

// ---------- views ----------

function newsItems() {
  return state.news.filter((it) => it.category !== 'releases'
    && (!state.topic || (it.topics || []).includes(state.topic))
    && (!state.onlyMine || isMine(it.stack))
    && matchesQuery([it.title, it.summary, it.sourceName, ...(it.cves || [])]));
}

function storyMeta(it) {
  const bits = [h('span', { class: 'src', text: it.sourceName })];
  if (it.kev) bits.push(h('span', { class: 'badge kev', title: 'Mentions a CVE in CISA’s Known Exploited Vulnerabilities catalog', text: 'EXPLOITED' }));
  for (const c of (it.cves || []).slice(0, 3)) bits.push(ext(nvd(c), { class: 'badge cve', text: c }));
  if (it.coverage >= 2) bits.push(h('span', { class: 'badge hot', title: 'Other stories cover the same CVE', text: `+${it.coverage} stories` }));
  for (const t of (it.topics || []).slice(0, 2)) bits.push(h('span', { class: 'badge topic', text: state.taxonomy.topics[t] || t }));
  return h('div', { class: 'meta' }, bits);
}

function renderNews(root) {
  const items = newsItems();
  if (!items.length) return root.append(emptyState());
  const shown = items.slice(0, state.limit);
  let currentDay = null;
  let list = null;
  for (const it of shown) {
    const d = new Date(it.date);
    const label = dayLabel(d);
    if (label !== currentDay) {
      currentDay = label;
      root.append(h('h2', { class: 'day', text: label }));
      list = h('ol', { class: 'stories' });
      root.append(list);
    }
    list.append(h('li', { class: `story${isMine(it.stack) ? ' mine' : ''}` },
      h('time', { datetime: it.date, text: timeFmt.format(d) }),
      h('div', {},
        h('h3', {}, ext(it.url, { text: it.title })),
        it.summary ? h('p', { text: it.summary }) : null,
        storyMeta(it))));
  }
  showMore(items.length > shown.length);
}

function renderExploited(root) {
  root.append(h('p', { class: 'intro' },
    'The newest additions to CISA’s ', h('strong', { text: 'Known Exploited Vulnerabilities' }),
    ` catalog (${state.kevTotal.toLocaleString()} entries in total). If you run one of these, patch first and read later.`));
  const items = state.kev.filter((v) => (!state.onlyMine || isMine(v.stack))
    && matchesQuery([v.cve, v.vendor, v.product, v.name, v.description]));
  if (!items.length) return root.append(emptyState());
  root.append(h('ol', { class: 'rows' }, items.slice(0, state.limit).map((v) =>
    h('li', { class: `row${isMine(v.stack) ? ' mine' : ''}` },
      h('div', { class: 'row-top' },
        ext(v.url, { class: 'row-id', text: v.cve }),
        v.ransomware ? h('span', { class: 'badge ransom', text: 'RANSOMWARE' }) : null,
        h('span', { class: 'row-date', text: `added ${shortDate(v.dateAdded)}` })),
      h('h3', { text: vendorProduct(v) }),
      h('p', { text: v.description || v.name }),
      v.dueDate ? h('div', { class: 'meta' }, h('span', { text: `US federal remediation due ${shortDate(v.dueDate)}` })) : null))));
  showMore(items.length > state.limit);
}

function renderAdvisories(root) {
  root.append(h('p', { class: 'intro' }, 'Recently published, reviewed advisories from the GitHub Advisory Database, covering open-source packages across npm, PyPI, Maven, Go, RubyGems, crates.io and more.'));
  const items = state.advisories.filter((a) => (!state.onlyMine || isMine(a.stack))
    && matchesQuery([a.id, a.cve, a.summary, ...(a.ecosystems || []), ...(a.packages || [])]));
  if (!items.length) return root.append(emptyState());
  root.append(h('ol', { class: 'rows' }, items.slice(0, state.limit).map((a) =>
    h('li', { class: `row${isMine(a.stack) ? ' mine' : ''}` },
      h('div', { class: 'row-top' },
        ext(a.url, { class: 'row-id', text: a.id }),
        h('span', { class: `badge sev-${a.severity}`, text: a.severity.toUpperCase() }),
        a.cve ? h('span', { class: 'badge cve', text: a.cve }) : null,
        h('span', { class: 'row-date', text: shortDate(a.published) })),
      h('h3', { text: a.summary }),
      h('div', { class: 'meta' },
        (a.ecosystems || []).map((e) => h('span', { class: 'badge topic', text: e })),
        (a.packages || []).length ? h('span', { text: a.packages.join(', ') }) : null)))));
  showMore(items.length > state.limit);
}

function renderReleases(root) {
  root.append(h('p', { class: 'intro' }, 'Stable releases of widely used security and infrastructure tools. Pre-releases are filtered out.'));
  const items = state.news.filter((it) => it.category === 'releases'
    && (!state.onlyMine || isMine(it.stack))
    && matchesQuery([it.title, it.sourceName, it.summary]));
  if (!items.length) return root.append(emptyState());
  root.append(h('ol', { class: 'rows' }, items.slice(0, state.limit).map((it) =>
    h('li', { class: `row${isMine(it.stack) ? ' mine' : ''}` },
      h('div', { class: 'row-top' },
        ext(it.url, { class: 'row-id', text: releaseName(it) }),
        h('span', { class: 'row-date', text: shortDate(it.date) })),
      it.summary ? h('p', { text: it.summary }) : null))));
  showMore(items.length > state.limit);
}

function renderSources(root) {
  const s = state.status;
  root.append(h('p', { class: 'intro' },
    'Every story comes from a public feed listed here. The site is rebuilt every hour by a GitHub Action; nothing is tracked and there is no server. ',
    'Want a source added? Open an issue or a pull request against ', h('code', { text: 'config/sources.json' }), '.'));
  if (s) {
    const ok = s.sources.filter((x) => x.ok).length;
    root.append(h('h2', { text: `Sources (${ok}/${s.sources.length} healthy on last build)` }));
    root.append(h('div', { class: 'sources-grid' }, s.sources.map((src) =>
      h('div', { class: 'source-card' },
        h('div', {}, h('span', { class: `status-dot${src.ok ? '' : ' bad'}`, title: src.ok ? 'OK' : 'Failing' }), ext(src.site, { text: src.name })),
        h('small', { text: src.ok ? `${src.category} · ${src.count} items in last fetch` : `${src.category} · failing: ${src.error}` })))));
  }
  root.append(h('h2', { text: 'RSS feeds' }));
  root.append(h('ul', { class: 'feed-links' },
    h('li', {}, h('a', { href: 'feed.xml', text: 'All stories' })),
    Object.entries(state.taxonomy.topics).map(([id, label]) => h('li', {}, h('a', { href: `feeds/${id}.xml`, text: label }))),
    h('li', {}, h('a', { href: 'feeds/releases.xml', text: 'Tool releases' }))));
}

function emptyState() {
  const parts = [];
  if (state.q) parts.push(`matching “${state.q}”`);
  if (state.onlyMine) parts.push('in your stack');
  if (state.topic) parts.push(`tagged ${state.taxonomy.topics[state.topic]}`);
  return h('div', { class: 'empty' }, `Nothing ${parts.join(' ') || 'here yet'}. `,
    (state.q || state.onlyMine || state.topic) ? h('button', { class: 'btn', type: 'button', onclick: resetFilters, text: 'Clear filters' }) : null);
}

function resetFilters() {
  state.q = ''; document.getElementById('search').value = '';
  state.onlyMine = false; document.getElementById('mystack-toggle').checked = false;
  setTopic(null);
}

function showMore(more) {
  const btn = document.getElementById('more');
  btn.hidden = !more;
}

function renderChips() {
  const el = document.getElementById('chips');
  el.replaceChildren();
  if (state.view !== 'news') return;
  const base = state.news.filter((it) => it.category !== 'releases');
  const counts = {};
  for (const it of base) for (const t of it.topics || []) counts[t] = (counts[t] || 0) + 1;
  el.append(h('button', { class: 'chip', type: 'button', 'aria-pressed': String(!state.topic), onclick: () => setTopic(null), text: 'All' }));
  for (const [id, label] of Object.entries(state.taxonomy.topics)) {
    if (!counts[id]) continue;
    el.append(h('button', {
      class: 'chip', type: 'button', 'aria-pressed': String(state.topic === id),
      onclick: () => setTopic(state.topic === id ? null : id), text: label,
    }));
  }
}

function renderSidebar() {
  const kevEl = document.getElementById('side-kev');
  kevEl.replaceChildren(...state.kev.slice(0, 6).map((v) =>
    h('li', { class: isMine(v.stack) ? 'mine' : '' },
      ext(v.url, { text: vendorProduct(v) }),
      h('div', { class: 'sub' }, h('span', { class: 'mono', text: v.cve }), h('span', { text: shortDate(v.dateAdded) }),
        v.ransomware ? h('span', { class: 'badge ransom', text: 'RANSOMWARE' }) : null))));

  const advEl = document.getElementById('side-adv');
  const sevRank = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
  const topAdv = state.advisories.slice(0, 30).sort((a, b) => (sevRank[a.severity] ?? 5) - (sevRank[b.severity] ?? 5)).slice(0, 5);
  advEl.replaceChildren(...topAdv.map((a) =>
    h('li', { class: isMine(a.stack) ? 'mine' : '' },
      ext(a.url, { text: a.summary }),
      h('div', { class: 'sub' }, h('span', { class: `badge sev-${a.severity}`, text: a.severity.toUpperCase() }),
        h('span', { text: (a.ecosystems || []).join(', ') })))));

  const relEl = document.getElementById('side-rel');
  relEl.replaceChildren(...state.news.filter((i) => i.category === 'releases').slice(0, 6).map((it) =>
    h('li', { class: isMine(it.stack) ? 'mine' : '' },
      ext(it.url, { text: releaseName(it) }),
      h('div', { class: 'sub' }, h('span', { text: ago(it.date) })))));

  if (!kevEl.children.length) kevEl.append(h('li', { class: 'muted', text: 'Unavailable on last build.' }));
  if (!advEl.children.length) advEl.append(h('li', { class: 'muted', text: 'Unavailable on last build.' }));
  if (!relEl.children.length) relEl.append(h('li', { class: 'muted', text: 'No recent releases.' }));

  const recentKev = state.kev.filter((v) => Date.now() - new Date(`${v.dateAdded}T00:00:00`) < 7 * 86400000).length;
  document.getElementById('kev-count').textContent = recentKev ? String(recentKev) : '';
  document.getElementById('kev-count').title = `${recentKev} added in the last 7 days`;
}

function renderUpdated() {
  const el = document.getElementById('updated');
  if (!state.generatedAt) return;
  el.textContent = `updated ${ago(state.generatedAt)}`;
  el.title = new Date(state.generatedAt).toString();
  el.classList.toggle('stale', Date.now() - new Date(state.generatedAt) > 3 * 3600000);
}

function renderStackButton() {
  const c = document.getElementById('stack-count');
  c.hidden = state.stack.size === 0;
  c.textContent = String(state.stack.size);
  document.getElementById('mystack-toggle-wrap').hidden = state.stack.size === 0 || state.view === 'sources';
  if (state.stack.size === 0) { state.onlyMine = false; document.getElementById('mystack-toggle').checked = false; }
}

const TITLES = { news: 'Latest stories', exploited: 'Exploited now', advisories: 'Advisories', releases: 'Tool releases', sources: 'Sources' };

function render() {
  for (const tab of document.querySelectorAll('.tab')) {
    if (tab.dataset.view === state.view) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  document.getElementById('view-title').textContent = TITLES[state.view];
  const root = document.getElementById('view');
  root.replaceChildren();
  showMore(false);
  renderChips();
  renderStackButton();
  ({ news: renderNews, exploited: renderExploited, advisories: renderAdvisories, releases: renderReleases, sources: renderSources })[state.view](root);
  renderSidebar();
  renderUpdated();
}

// ---------- stack dialog ----------

function openStackDialog() {
  const dlg = document.getElementById('stack-dialog');
  const opts = document.getElementById('stack-options');
  opts.replaceChildren(...Object.entries(state.taxonomy.stack).map(([id, label]) =>
    h('label', { class: 'stack-opt' },
      h('input', { type: 'checkbox', value: id, checked: state.stack.has(id) }),
      h('span', { text: label }))));
  dlg.showModal();
}

function wireStackDialog() {
  const dlg = document.getElementById('stack-dialog');
  document.getElementById('stack-btn').addEventListener('click', openStackDialog);
  document.getElementById('stack-clear').addEventListener('click', () => {
    for (const cb of dlg.querySelectorAll('input[type=checkbox]')) cb.checked = false;
  });
  dlg.addEventListener('close', () => {
    if (dlg.returnValue !== 'save') return;
    state.stack = new Set([...dlg.querySelectorAll('input[type=checkbox]:checked')].map((cb) => cb.value));
    saveStack();
    render();
  });
}

// ---------- boot ----------

function wire() {
  const search = document.getElementById('search');
  let t;
  search.addEventListener('input', () => {
    clearTimeout(t);
    t = setTimeout(() => { state.q = search.value.trim(); state.limit = PAGE; render(); }, 120);
  });
  search.addEventListener('keydown', (e) => { if (e.key === 'Escape') { search.value = ''; state.q = ''; render(); search.blur(); } });
  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && !/input|textarea|select/i.test(document.activeElement?.tagName || '') && !document.querySelector('dialog[open]')) {
      e.preventDefault(); search.focus();
    }
  });
  document.getElementById('mystack-toggle').addEventListener('change', (e) => { state.onlyMine = e.target.checked; state.limit = PAGE; render(); });
  document.getElementById('more').addEventListener('click', () => { state.limit += PAGE; render(); });
  document.getElementById('theme-btn').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('dsw-theme', next); } catch { /* ignore */ }
  });
  window.addEventListener('hashchange', () => { readRoute(); render(); window.scrollTo({ top: 0 }); });
  wireStackDialog();

  // Refresh data quietly when the tab regains focus after a while.
  let lastLoad = Date.now();
  document.addEventListener('visibilitychange', async () => {
    if (document.visibilityState !== 'visible' || Date.now() - lastLoad < 10 * 60000) return;
    lastLoad = Date.now();
    try { await load(); render(); } catch { /* keep showing what we have */ }
  });
  setInterval(renderUpdated, 60000);
}

(async function boot() {
  wire();
  try {
    await load();
    readRoute();
    render();
  } catch (err) {
    document.getElementById('view').replaceChildren(
      h('div', { class: 'empty' }, 'Couldn’t load the latest data. ', h('small', { text: String(err.message || err) })));
  }
})();
