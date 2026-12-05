#!/usr/bin/env node
// Build script: fetches feeds + public APIs, tags and de-duplicates items,
// merges with previously published history and writes a static site to dist/.
//
// Usage:
//   node scripts/build.mjs            # live fetch
//   node scripts/build.mjs --offline  # use fixtures/ (no network), for local dev
//
// Env:
//   SITE_URL       Public URL of the site (overrides config/site.json siteUrl)
//   GITHUB_TOKEN   Optional; raises the GitHub API rate limit for advisories
//   NO_HISTORY=1   Skip merging previously published data

import { readFile, writeFile, mkdir, cp, rm, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseFeed, truncate, normaliseUrl, normaliseTitle, toPlainText } from './lib/feed.mjs';
import { createTagger, extractCves } from './lib/tagger.mjs';
import { clusterStories, scoreItem, topStories } from './lib/rank.mjs';
import { updateArchive, renderDigestHtml, renderDigestIndex, renderDigestMarkdown, digestTitle } from './lib/digest.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(ROOT, 'dist');
const OFFLINE = process.argv.includes('--offline');
const NOW = new Date();
const USER_AGENT = 'DSOTriage/1.0 (+https://dsotriage.com; open-source news aggregator)';

const readJson = async (p) => JSON.parse(await readFile(join(ROOT, p), 'utf8'));
const site = await readJson('config/site.json');
const { sources, apis } = await readJson('config/sources.json');
const taxonomy = await readJson('config/taxonomy.json');
const tag = createTagger(taxonomy);
const SITE_URL = (process.env.SITE_URL || site.siteUrl).replace(/\/$/, '');

// ---------- fetching ----------

async function fetchText(url, { timeout = 20000, headers = {} } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: 'follow',
      headers: { 'user-agent': USER_AGENT, accept: '*/*', ...headers },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  } catch (err) {
    if (err.name === 'AbortError') throw new Error('Timed out');
    throw new Error(err.cause?.code || err.message);
  } finally {
    clearTimeout(t);
  }
}

async function fixture(name) {
  const p = join(ROOT, 'fixtures', name);
  if (!existsSync(p)) throw new Error('no fixture (offline mode)');
  // Fixtures use relative date tokens so local previews always look fresh:
  // {{RFC:5}} = RFC 822 date 5 hours ago, {{ISO:5}} = ISO date 5 hours ago, {{DAY:2}} = YYYY-MM-DD 2 days ago.
  const ago = (h) => new Date(NOW.getTime() - Number(h) * 3600000);
  return (await readFile(p, 'utf8'))
    .replace(/\{\{RFC:(\d+)\}\}/g, (_, h) => ago(h).toUTCString())
    .replace(/\{\{ISO:(\d+)\}\}/g, (_, h) => ago(h).toISOString())
    .replace(/\{\{DAY:(-?\d+)\}\}/g, (_, d) => ago(d * 24).toISOString().slice(0, 10));
}

async function mapLimit(list, limit, fn) {
  const out = new Array(list.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(limit, list.length) }, async () => {
    while (i < list.length) {
      const idx = i++;
      out[idx] = await fn(list[idx], idx);
    }
  });
  await Promise.all(workers);
  return out;
}

const hash = (s) => createHash('sha1').update(s).digest('hex').slice(0, 12);

const PRERELEASE = /(?:^|[-.\s_])(rc|alpha|beta|pre|preview|dev|nightly|snapshot)[.\d]*\b/i;

function clampDate(iso) {
  if (!iso) return NOW.toISOString();
  return new Date(iso) > NOW ? NOW.toISOString() : iso;
}

// ---------- sources ----------

async function loadSource(src) {
  const started = Date.now();
  try {
    const body = OFFLINE ? await fixture(`feeds/${src.id}.xml`) : await fetchText(src.url);
    const feed = parseFeed(body);
    const items = [];
    for (const raw of feed.items.slice(0, 40)) {
      if (!raw.title || !raw.link || !/^https?:\/\//i.test(raw.link)) continue;
      if (src.category === 'releases' && PRERELEASE.test(raw.title)) continue;
      const summary = truncate(raw.summary, site.summaryLength);
      const text = `${raw.title} ${summary}`;
      const tags = tag(`${text} ${src.category === 'releases' ? src.name : ''}`);
      const url = normaliseUrl(raw.link);
      items.push({
        id: hash(url),
        title: truncate(raw.title, 200),
        url: raw.link,
        source: src.id,
        sourceName: src.name,
        category: src.category,
        date: clampDate(raw.date),
        summary,
        topics: tags.topics,
        stack: tags.stack,
        cves: extractCves(`${raw.title} ${raw.summary}`),
      });
    }
    return { src, items, ok: true, count: items.length, ms: Date.now() - started };
  } catch (err) {
    return { src, items: [], ok: false, error: err.message, ms: Date.now() - started };
  }
}

async function loadKev() {
  try {
    const body = OFFLINE ? await fixture('kev.json') : await fetchText(apis.kev, { timeout: 30000 });
    const data = JSON.parse(body);
    const vulns = (data.vulnerabilities || [])
      .slice()
      .sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''));
    return {
      ok: true,
      catalogVersion: data.catalogVersion,
      total: vulns.length,
      allCves: new Set(vulns.map((v) => v.cveID)),
      all: vulns.map((v) => ({
        cve: v.cveID, vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName,
        dateAdded: v.dateAdded, ransomware: (v.knownRansomwareCampaignUse || '').toLowerCase() === 'known',
        url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
      })),
      recent: vulns.slice(0, 80).map((v) => ({
        cve: v.cveID,
        vendor: v.vendorProject,
        product: v.product,
        name: v.vulnerabilityName,
        dateAdded: v.dateAdded,
        dueDate: v.dueDate,
        ransomware: (v.knownRansomwareCampaignUse || '').toLowerCase() === 'known',
        description: truncate(v.shortDescription || '', 220),
        stack: tag(`${v.vendorProject} ${v.product} ${v.vulnerabilityName}`).stack,
        url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
      })),
    };
  } catch (err) {
    return { ok: false, error: err.message, total: 0, allCves: new Set(), all: [], recent: [] };
  }
}

async function loadAdvisories() {
  try {
    const headers = { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' };
    if (process.env.GITHUB_TOKEN) headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
    const body = OFFLINE ? await fixture('advisories.json') : await fetchText(apis.githubAdvisories, { headers });
    const list = JSON.parse(body);
    return {
      ok: true,
      items: list.map((a) => {
        const ecosystems = [...new Set((a.vulnerabilities || []).map((v) => v.package?.ecosystem).filter(Boolean))];
        const packages = [...new Set((a.vulnerabilities || []).map((v) => v.package?.name).filter(Boolean))].slice(0, 5);
        return {
          id: a.ghsa_id,
          cve: a.cve_id || null,
          summary: truncate(toPlainText(a.summary || ''), 200),
          severity: a.severity || 'unknown',
          published: a.published_at,
          url: a.html_url,
          ecosystems,
          packages,
          stack: tag(`${a.summary} ${ecosystems.join(' ')} ${packages.join(' ')}`).stack
            .concat(ecosystems.includes('npm') ? ['node'] : [])
            .concat(ecosystems.includes('pip') ? ['python'] : [])
            .concat(ecosystems.includes('maven') ? ['java'] : [])
            .concat(ecosystems.includes('go') ? ['go'] : [])
            .filter((v, i, arr) => arr.indexOf(v) === i),
        };
      }),
    };
  } catch (err) {
    return { ok: false, error: err.message, items: [] };
  }
}

// Previously published data: read from PREVIOUS_DIR (the last deployment's artifact,
// restored by the workflow) when available, otherwise fetch it from the live site.
async function loadPrevious(rel) {
  const dir = process.env.PREVIOUS_DIR;
  if (dir && existsSync(join(dir, rel))) {
    console.log(`  previous ${rel}: restored from last deployment`);
    return readFile(join(dir, rel), 'utf8');
  }
  return fetchText(`${SITE_URL}/${rel}`, { timeout: 15000 });
}

async function loadHistory() {
  if (OFFLINE || process.env.NO_HISTORY) return [];
  try {
    const body = await loadPrevious('data/news.json');
    const data = JSON.parse(body);
    return Array.isArray(data.items) ? data.items : [];
  } catch (err) {
    console.log(`  history: none merged (${err.message}) – fine on first deploy`);
    return [];
  }
}

async function loadDigestArchive() {
  if (OFFLINE || process.env.NO_HISTORY) return { weeks: {} };
  try {
    return JSON.parse(await loadPrevious('data/digests.json'));
  } catch (err) {
    console.log(`  digest archive: none merged (${err.message})`);
    return { weeks: {} };
  }
}

// ---------- merge / dedupe ----------

function mergeItems(fresh, previous, kevCves) {
  const byUrl = new Map();
  const seenTitles = new Map();
  const cutoff = NOW.getTime() - site.retentionDays * 86400000;

  // Fresh items win over history; within each group, earliest seen title wins.
  for (const item of [...fresh, ...previous]) {
    if (!item?.url || !item.title) continue;
    if (new Date(item.date).getTime() < cutoff) continue;
    const key = normaliseUrl(item.url);
    if (byUrl.has(key)) continue;
    const tkey = normaliseTitle(item.title);
    if (tkey.length > 20 && seenTitles.has(tkey)) continue;
    byUrl.set(key, item);
    seenTitles.set(tkey, true);
  }

  const items = [...byUrl.values()];

  // Re-tag everything (so taxonomy edits apply to history too) and flag exploited CVEs.
  for (const it of items) {
    const t = tag(`${it.title} ${it.summary} ${it.category === 'releases' ? it.sourceName : ''}`);
    it.topics = t.topics;
    it.stack = t.stack;
    it.kev = (it.cves || []).some((c) => kevCves.has(c));
  }

  items.sort((a, b) => b.date.localeCompare(a.date));
  clusterStories(items);
  for (const it of items) it.score = scoreItem(it, NOW.getTime());
  return items.slice(0, site.maxItems);
}

// ---------- output ----------

const xmlEscape = (s = '') =>
  String(s).replace(/[<>&'"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[c]);

function rss({ title, description, path, items }) {
  const entries = items
    .map(
      (it) => `    <item>
      <title>${xmlEscape(it.title)}</title>
      <link>${xmlEscape(it.url)}</link>
      <guid isPermaLink="false">${xmlEscape(it.id)}</guid>
      <pubDate>${new Date(it.date).toUTCString()}</pubDate>
      <source url="${xmlEscape(SITE_URL + path)}">${xmlEscape(it.sourceName)}</source>
      <description>${xmlEscape(`${it.summary} (via ${it.sourceName})`)}</description>
${(it.topics || []).map((t) => `      <category>${xmlEscape(t)}</category>`).join('\n')}
    </item>`
    )
    .join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>${xmlEscape(title)}</title>
    <link>${xmlEscape(SITE_URL + '/')}</link>
    <atom:link href="${xmlEscape(SITE_URL + path)}" rel="self" type="application/rss+xml"/>
    <description>${xmlEscape(description)}</description>
    <lastBuildDate>${NOW.toUTCString()}</lastBuildDate>
${entries}
  </channel>
</rss>
`;
}

async function writeJson(rel, data) {
  const p = join(DIST, rel);
  await mkdir(dirname(p), { recursive: true });
  await writeFile(p, JSON.stringify(data));
}

// ---------- main ----------

console.log(`Building ${site.title}${OFFLINE ? ' (offline fixtures)' : ''}…`);

// Offline previews only use sources that have a fixture file.
const activeSources = OFFLINE ? sources.filter((s) => existsSync(join(ROOT, 'fixtures', 'feeds', `${s.id}.xml`))) : sources;

const [results, kev, advisories, history, digestArchive] = await Promise.all([
  mapLimit(activeSources, 6, loadSource),
  loadKev(),
  loadAdvisories(),
  loadHistory(),
  loadDigestArchive(),
]);

for (const r of results) {
  console.log(`  ${r.ok ? '✓' : '✗'} ${r.src.name.padEnd(36)} ${r.ok ? `${r.count} items` : r.error} (${r.ms}ms)`);
}
console.log(`  ${kev.ok ? '✓' : '✗'} CISA KEV ${kev.ok ? `${kev.total} entries` : kev.error}`);
console.log(`  ${advisories.ok ? '✓' : '✗'} GitHub advisories ${advisories.ok ? `${advisories.items.length} items` : advisories.error}`);

const fresh = results.flatMap((r) => r.items);
const items = mergeItems(fresh, history, kev.allCves);
const okCount = results.filter((r) => r.ok).length;

if (okCount === 0 && !kev.ok && history.length === 0) {
  console.error('All sources failed and there is no history to fall back on – aborting so the live site is not replaced with an empty one.');
  process.exit(1);
}

await rm(DIST, { recursive: true, force: true });
await cp(join(ROOT, 'site'), DIST, { recursive: true });

const generatedAt = NOW.toISOString();
const newsItems = items.filter((i) => i.category !== 'releases');
const releaseItems = items.filter((i) => i.category === 'releases');

await writeJson('data/news.json', { generatedAt, top: topStories(items, NOW.getTime()), items });
await writeJson('data/kev.json', { generatedAt, ok: kev.ok, total: kev.total, catalogVersion: kev.catalogVersion, items: kev.recent });
await writeJson('data/advisories.json', { generatedAt, ok: advisories.ok, items: advisories.items });
await writeJson('data/taxonomy.json', {
  topics: Object.fromEntries(Object.entries(taxonomy.topics).map(([k, v]) => [k, v.label])),
  stack: Object.fromEntries(Object.entries(taxonomy.stack).map(([k, v]) => [k, v.label])),
});
await writeJson('data/status.json', {
  generatedAt,
  site: { title: site.title, tagline: site.tagline, url: SITE_URL },
  sources: results.map((r) => ({
    id: r.src.id, name: r.src.name, site: r.src.site || r.src.url, category: r.src.category,
    ok: r.ok, count: r.count || 0, error: r.error || null,
  })),
  kev: { ok: kev.ok, error: kev.error || null },
  advisories: { ok: advisories.ok, error: advisories.error || null },
});

// RSS outputs: everything, plus one per topic.
await writeFile(join(DIST, 'feed.xml'), rss({
  title: site.title, description: site.description, path: '/feed.xml', items: newsItems.slice(0, site.feedItems),
}));
await mkdir(join(DIST, 'feeds'), { recursive: true });
for (const [id, def] of Object.entries(taxonomy.topics)) {
  await writeFile(join(DIST, 'feeds', `${id}.xml`), rss({
    title: `${site.title} – ${def.label}`, description: `${def.label} stories from ${site.title}`,
    path: `/feeds/${id}.xml`, items: newsItems.filter((i) => i.topics.includes(id)).slice(0, site.feedItems),
  }));
}
await writeFile(join(DIST, 'feeds', 'releases.xml'), rss({
  title: `${site.title} – Tool releases`, description: 'Security tool releases', path: '/feeds/releases.xml',
  items: releaseItems.slice(0, site.feedItems),
}));

// Weekly digests: archive JSON + one HTML and Markdown page per week + weekly RSS.
const archive = updateArchive(digestArchive, {
  items, kevAll: kev.all, advisories: advisories.items, taxonomy, now: NOW.getTime(), retentionDays: site.retentionDays,
});
await writeJson('data/digests.json', archive);
await mkdir(join(DIST, 'digest'), { recursive: true });
const weekKeys = Object.keys(archive.weeks); // newest first
for (const [i, key] of weekKeys.entries()) {
  const d = archive.weeks[key];
  const ctx = { site, siteUrl: SITE_URL, prevKey: weekKeys[i + 1], nextKey: weekKeys[i - 1] };
  await writeFile(join(DIST, 'digest', `${key}.html`), renderDigestHtml(d, ctx));
  await writeFile(join(DIST, 'digest', `${key}.md`), renderDigestMarkdown(d, ctx));
}
await writeFile(join(DIST, 'digest', 'index.html'), renderDigestIndex(archive, { site, siteUrl: SITE_URL }));
const completeWeeks = weekKeys.map((k) => archive.weeks[k]).filter((d) => d.complete);
await writeFile(join(DIST, 'feeds', 'weekly.xml'), rss({
  title: `${site.title} – Weekly digest`, description: 'One summary per week: top stories, newly exploited vulnerabilities, advisories and releases.',
  path: '/feeds/weekly.xml',
  items: completeWeeks.slice(0, 20).map((d) => ({
    id: d.key, title: digestTitle(d, site), url: `${SITE_URL}/digest/${d.key}.html`, date: d.end,
    sourceName: site.title, summary: `${d.stats.stories} stories, ${d.stats.exploited} newly exploited vulnerabilities, ${d.stats.criticalAdvisories} critical advisories.`, topics: [],
  })),
}));

// Fill site title/description placeholders in HTML.
for (const f of (await readdir(DIST)).filter((f) => f.endsWith('.html'))) {
  const p = join(DIST, f);
  const html = (await readFile(p, 'utf8'))
    .replaceAll('{{SITE_TITLE}}', xmlEscape(site.title))
    .replaceAll('{{SITE_TAGLINE}}', xmlEscape(site.tagline))
    .replaceAll('{{SITE_DESCRIPTION}}', xmlEscape(site.description))
    .replaceAll('{{SITE_URL}}', xmlEscape(SITE_URL));
  await writeFile(p, html);
}
await writeFile(join(DIST, '.nojekyll'), '');

console.log(`Digests: ${weekKeys.join(', ') || 'none'}`);
console.log(`Done: ${newsItems.length} stories, ${releaseItems.length} releases, ${kev.recent.length} KEV, ${advisories.items.length} advisories → dist/`);
console.log(`Sources OK: ${okCount}/${results.length}`);
