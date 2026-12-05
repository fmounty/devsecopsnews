// Weekly digest: builds one compact summary per ISO week and renders it as
// static HTML (shareable, indexable), Markdown (paste into Slack/Teams) and RSS.

import { scoreItem } from './rank.mjs';

const DAY = 86400000;

/** ISO week for a date (UTC): { key: '2026-W49', year, week, start: Date (Mon 00:00Z), end: Date (next Mon) } */
export function isoWeek(dateLike) {
  const d = new Date(dateLike);
  const day = (d.getUTCDay() + 6) % 7; // Mon=0
  const start = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - day));
  const thursday = new Date(start.getTime() + 3 * DAY);
  const year = thursday.getUTCFullYear();
  const jan4 = new Date(Date.UTC(year, 0, 4));
  const week1 = new Date(jan4.getTime() - ((jan4.getUTCDay() + 6) % 7) * DAY);
  const week = Math.round((start - week1) / (7 * DAY)) + 1;
  return { key: `${year}-W${String(week).padStart(2, '0')}`, year, week, start, end: new Date(start.getTime() + 7 * DAY) };
}

const inWeek = (date, w) => { const t = new Date(date).getTime(); return t >= w.start.getTime() && t < w.end.getTime(); };

/**
 * Build a digest object for week `w`.
 * items: merged news items (with cluster/coverage/kev), kevAll: full KEV list (compact),
 * advisories: list of advisories, previous: archived digest for the same week (to keep data
 * that has since scrolled out of the live APIs).
 */
export function buildDigest(w, { items, kevAll, advisories, previous, taxonomy, now }) {
  const weekItems = items.filter((i) => inWeek(i.date, w));
  const news = weekItems.filter((i) => i.category !== 'releases');

  // One entry per story cluster, scored without recency decay (the whole week counts equally).
  const clusters = new Map();
  for (const it of news) {
    const key = it.cluster || it.id;
    const s = scoreItem(it, new Date(it.date).getTime());
    const cur = clusters.get(key);
    const isLead = it.id === key;
    if (!cur || (isLead && !cur.isLead) || (isLead === cur.isLead && s > cur.s)) clusters.set(key, { it, s: Math.max(s, cur?.s || 0), isLead });
    else cur.s = Math.max(cur.s, s);
  }
  const top = [...clusters.values()].sort((a, b) => b.s - a.s).slice(0, 12).map(({ it }) => ({
    title: it.title, url: it.url, sourceName: it.sourceName, date: it.date, summary: it.summary,
    kev: !!it.kev, cves: (it.cves || []).slice(0, 3), coverage: it.coverage || 0,
    alsoIn: it.alsoIn || [], topics: it.topics || [],
  }));

  const exploited = kevAll
    .filter((v) => inWeek(`${v.dateAdded}T12:00:00Z`, w))
    .map((v) => ({ cve: v.cve, vendor: v.vendor, product: v.product, name: v.name, dateAdded: v.dateAdded, ransomware: v.ransomware, url: v.url }));

  const advMap = new Map((previous?.advisories || []).map((a) => [a.id, a]));
  for (const a of advisories) {
    if (inWeek(a.published, w) && (a.severity === 'critical' || a.severity === 'high')) {
      advMap.set(a.id, { id: a.id, cve: a.cve, summary: a.summary, severity: a.severity, url: a.url, ecosystems: a.ecosystems, published: a.published });
    }
  }
  const advList = [...advMap.values()].sort((a, b) => (a.severity === b.severity ? b.published.localeCompare(a.published) : a.severity === 'critical' ? -1 : 1));

  // Latest stable release per tool this week.
  const relByTool = new Map();
  for (const r of weekItems.filter((i) => i.category === 'releases')) {
    if (!relByTool.has(r.source) || r.date > relByTool.get(r.source).date) relByTool.set(r.source, r);
  }
  const releases = [...relByTool.values()].sort((a, b) => b.date.localeCompare(a.date)).map((r) => {
    const tool = r.sourceName.replace(/ releases$/i, '');
    const title = r.title.replace(/^release[\s:-]+/i, '').trim();
    return { name: title.toLowerCase().startsWith(tool.toLowerCase()) ? title : `${tool} ${title}`, url: r.url, date: r.date };
  });

  const topicCounts = {};
  for (const c of clusters.values()) for (const t of c.it.topics || []) topicCounts[t] = (topicCounts[t] || 0) + 1;
  const topics = Object.entries(topicCounts).sort((a, b) => b[1] - a[1]).slice(0, 6)
    .map(([id, count]) => ({ id, label: taxonomy.topics[id]?.label || id, count }));

  return {
    key: w.key, year: w.year, week: w.week,
    start: w.start.toISOString(), end: w.end.toISOString(),
    complete: now >= w.end.getTime(),
    generatedAt: new Date(now).toISOString(),
    stats: {
      stories: clusters.size,
      sources: new Set(news.map((n) => n.source)).size,
      exploited: exploited.length,
      criticalAdvisories: advList.filter((a) => a.severity === 'critical').length,
    },
    top, exploited, advisories: advList.slice(0, 15), releases, topics,
  };
}

/** Recompute weeks fully covered by retained history; keep older weeks from the archive. */
export function updateArchive(archive, ctx) {
  const weeks = { ...(archive?.weeks || {}) };
  const cutoff = ctx.now - ctx.retentionDays * DAY;
  let w = isoWeek(ctx.now);
  while (w.start.getTime() >= cutoff) {
    const d = buildDigest(w, { ...ctx, previous: weeks[w.key] });
    // Only publish weeks we actually have stories for (avoids empty weeks from before the site existed).
    if (d.stats.stories || weeks[w.key]) weeks[w.key] = d;
    w = isoWeek(w.start.getTime() - DAY);
  }
  const keys = Object.keys(weeks).sort().reverse().slice(0, 104);
  return { weeks: Object.fromEntries(keys.map((k) => [k, weeks[k]])) };
}

// ---------- rendering ----------

const vp = (v) => ((v.product || '').toLowerCase().startsWith((v.vendor || '').toLowerCase()) ? v.product : `${v.vendor} ${v.product}`);
const esc = (s = '') => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const safeHref = (u) => (/^https?:\/\//i.test(u || '') ? esc(u) : '#');
const fmtDay = (d, opts) => new Date(d).toLocaleDateString('en-GB', { timeZone: 'UTC', ...opts });

export function weekLabel(d) {
  const last = new Date(new Date(d.end).getTime() - DAY);
  return `${fmtDay(d.start, { day: 'numeric', month: 'short' })} – ${fmtDay(last, { day: 'numeric', month: 'short', year: 'numeric' })}`;
}

export function digestTitle(d, site) {
  return `${site.title} weekly · week ${d.week}, ${d.year}${d.complete ? '' : ' (so far)'}`;
}

function lede(d) {
  const parts = [`${d.stats.stories} stories from ${d.stats.sources} sources`];
  if (d.stats.exploited) parts.push(`${d.stats.exploited} newly exploited vulnerabilit${d.stats.exploited === 1 ? 'y' : 'ies'}`);
  if (d.stats.criticalAdvisories) parts.push(`${d.stats.criticalAdvisories} critical package advisor${d.stats.criticalAdvisories === 1 ? 'y' : 'ies'}`);
  const hot = d.topics.slice(0, 3).map((t) => t.label.toLowerCase());
  return `${parts.join(', ')}.${hot.length ? ` Most coverage: ${hot.join(', ')}.` : ''}`;
}

function shell({ site, siteUrl, title, description, canonical, body }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}">
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'none'">
  <meta property="og:title" content="${esc(title)}">
  <meta property="og:description" content="${esc(description)}">
  <meta property="og:type" content="article">
  <meta property="og:url" content="${esc(canonical)}">
  <link rel="canonical" href="${esc(canonical)}">
  <meta property="og:image" content="${esc(siteUrl)}/og-image.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="Triage: DevSecOps news, prioritised. Exploited CVEs, top stories, critical advisories and tool releases.">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${esc(title)}">
  <meta name="twitter:description" content="${esc(description)}">
  <meta name="twitter:image" content="${esc(siteUrl)}/og-image.png">
  <meta property="og:site_name" content="${esc(site.title)}">
  <link rel="icon" href="../favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="../apple-touch-icon.png">
  <link rel="manifest" href="../manifest.webmanifest">
  <meta name="apple-mobile-web-app-capable" content="yes">
  <meta name="mobile-web-app-capable" content="yes">
  <meta name="apple-mobile-web-app-title" content="Triage">
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
  <meta name="theme-color" content="#0b0f14">
  <link rel="alternate" type="application/rss+xml" title="${esc(site.title)} weekly" href="../feeds/weekly.xml">
  <link rel="stylesheet" href="../style.css">
  <script src="../theme.js"></script>
</head>
<body>
  <header class="masthead">
    <div class="wrap masthead-row">
      <a class="brand" href="../">
        <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7L16 2Z" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/><path d="M9 17h4l2-5 3 9 2-4h3" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span class="brand-text"><strong>${esc(site.title)}</strong><span class="tagline">${esc(site.tagline)}</span></span>
      </a>
      <div class="masthead-tools">
        <button id="theme-btn" class="btn icon" type="button" aria-label="Toggle colour theme">
          <svg class="i-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
          <svg class="i-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5Z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
        </button>
        <a class="btn icon" href="../feeds/weekly.xml" aria-label="Weekly RSS feed" title="Weekly RSS feed"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 5a14 14 0 0 1 14 14M5 11a8 8 0 0 1 8 8" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/><circle cx="6" cy="18" r="1.8" fill="currentColor"/></svg></a>
      </div>
    </div>
    <nav class="wrap tabs" aria-label="Sections">
      <a href="../#/" class="tab">Latest</a>
      <a href="../#/exploited" class="tab">Exploited now</a>
      <a href="../#/advisories" class="tab">Advisories</a>
      <a href="../#/releases" class="tab">Tool releases</a>
      <a href="./" class="tab" aria-current="page">Weekly</a>
      <a href="../#/sources" class="tab">Sources</a>
    </nav>
  </header>
  <main class="wrap digest">
${body}
  </main>
  <footer class="wrap footer"><p>Headlines link to the original publishers; summaries are short excerpts and all rights remain with them. Vulnerability data from CISA KEV and the GitHub Advisory Database.</p></footer>
  <script src="../digest.js"></script>
</body>
</html>
`;
}

export function renderDigestHtml(d, { site, siteUrl, prevKey, nextKey }) {
  const title = digestTitle(d, site);
  const topHtml = d.top.map((s) => `
      <li>
        <a class="dtitle" href="${safeHref(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.title)}</a>
        <div class="dmeta"><span>${esc(s.sourceName)}</span>${s.kev ? '<span class="badge kev">EXPLOITED</span>' : ''}${s.cves.map((c) => `<span class="badge cve">${esc(c)}</span>`).join('')}${s.coverage ? `<span class="badge hot">+${s.coverage} source${s.coverage === 1 ? '' : 's'}</span>` : ''}</div>
        ${s.summary ? `<p class="dsum">${esc(s.summary)}</p>` : ''}
        ${s.alsoIn.length ? `<div class="also">Also: ${s.alsoIn.map((o) => `<a href="${safeHref(o.url)}" target="_blank" rel="noopener noreferrer">${esc(o.sourceName)}</a>`).join(', ')}</div>` : ''}
      </li>`).join('');

  const kevHtml = d.exploited.length ? `
    <h2>Newly exploited (CISA KEV)</h2>
    <ul class="compact">${d.exploited.map((v) => `
      <li><a class="mono" href="${safeHref(v.url)}" target="_blank" rel="noopener noreferrer">${esc(v.cve)}</a> <span>${esc(vp(v))}: ${esc(v.name)}</span>${v.ransomware ? ' <span class="badge ransom">RANSOMWARE</span>' : ''}</li>`).join('')}
    </ul>` : '';

  const advHtml = d.advisories.length ? `
    <h2>Critical &amp; high package advisories</h2>
    <ul class="compact">${d.advisories.map((a) => `
      <li><span class="badge sev-${esc(a.severity)}">${esc(a.severity.toUpperCase())}</span> <a href="${safeHref(a.url)}" target="_blank" rel="noopener noreferrer">${esc(a.summary)}</a> <span class="muted">${esc((a.ecosystems || []).join(', '))}</span></li>`).join('')}
    </ul>` : '';

  const relHtml = d.releases.length ? `
    <h2>Tool releases</h2>
    <ul class="compact">${d.releases.map((r) => `
      <li><a href="${safeHref(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.name)}</a> <span class="muted mono">${esc(fmtDay(r.date, { weekday: 'short', day: 'numeric', month: 'short' }))}</span></li>`).join('')}
    </ul>` : '';

  const body = `
    <p class="digest-kicker">Week ${d.week} · ${esc(weekLabel(d))}${d.complete ? '' : ' · in progress'}</p>
    <h1>This week in DevSecOps</h1>
    <p class="digest-lede">${esc(lede(d))}</p>
    <div class="digest-actions">
      <button class="btn" type="button" id="copy-md" data-src="${esc(d.key)}.md">Copy as Markdown</button>
      <a class="btn" href="${esc(d.key)}.md">View Markdown</a>
      <a class="btn" href="./">All weeks</a>
    </div>
    <div class="digest-stats">
      <div class="stat"><strong>${d.stats.stories}</strong><span>stories</span></div>
      <div class="stat"><strong>${d.stats.sources}</strong><span>sources</span></div>
      <div class="stat"><strong>${d.stats.exploited}</strong><span>newly exploited CVEs</span></div>
      <div class="stat"><strong>${d.stats.criticalAdvisories}</strong><span>critical advisories</span></div>
    </div>
    <h2>Top stories</h2>
    <ol class="dlist">${topHtml || '<li>No stories yet this week.</li>'}
    </ol>
    ${kevHtml}
    ${advHtml}
    ${relHtml}
    <nav class="digest-nav">
      <span>${prevKey ? `<a href="${esc(prevKey)}.html">← Week before</a>` : ''}</span>
      <span>${nextKey ? `<a href="${esc(nextKey)}.html">Week after →</a>` : ''}</span>
    </nav>`;
  return shell({ site, siteUrl, title, description: lede(d), canonical: `${siteUrl}/digest/${d.key}.html`, body });
}

export function renderDigestIndex(archive, { site, siteUrl }) {
  const weeks = Object.values(archive.weeks);
  const body = `
    <p class="digest-kicker">Weekly digest</p>
    <h1>This week in DevSecOps</h1>
    <p class="digest-lede">Every week, the top stories ranked by exploitation and coverage, newly exploited vulnerabilities, critical package advisories and tool releases, on one page you can share with your team. Subscribe via <a href="../feeds/weekly.xml">RSS</a>.</p>
    <ul class="weeks">${weeks.map((d) => `
      <li><a href="${esc(d.key)}.html"><span><strong>Week ${d.week}, ${d.year}</strong>${d.complete ? '' : ' (so far)'} · ${esc(weekLabel(d))}</span><small>${d.stats.stories} stories · ${d.stats.exploited} exploited</small></a></li>`).join('') || '<li><a href="../">No digests yet</a></li>'}
    </ul>`;
  return shell({ site, siteUrl, title: `${site.title}: weekly digest`, description: 'Weekly DevSecOps digest', canonical: `${siteUrl}/digest/`, body });
}

const mdText = (t = '') => t.replace(/([\[\]])/g, '\\$1');

export function renderDigestMarkdown(d, { site, siteUrl }) {
  const lines = [
    `**${digestTitle(d, site)}** (${weekLabel(d)})`,
    lede(d),
    '',
    '**Top stories**',
    ...d.top.slice(0, 8).map((s, i) => `${i + 1}. ${s.kev ? '🔴 ' : ''}[${mdText(s.title)}](${s.url}) (${s.sourceName}${s.coverage ? `, +${s.coverage} sources` : ''})`),
  ];
  if (d.exploited.length) {
    lines.push('', '**Newly exploited (CISA KEV)**', ...d.exploited.slice(0, 10).map((v) => `• [${v.cve}](${v.url}): ${vp(v)}${v.ransomware ? ' (ransomware)' : ''}`));
  }
  if (d.advisories.length) {
    lines.push('', '**Critical & high advisories**', ...d.advisories.slice(0, 6).map((a) => `• ${a.severity.toUpperCase()}: [${mdText(a.summary)}](${a.url})`));
  }
  if (d.releases.length) lines.push('', `**Releases:** ${d.releases.map((r) => r.name).join(', ')}`);
  lines.push('', `Full digest: ${siteUrl}/digest/${d.key}.html`);
  return lines.join('\n') + '\n';
}
