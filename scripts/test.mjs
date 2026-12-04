// Zero-dependency tests using Node's built-in test runner: `npm test`
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { parseFeed, toPlainText, truncate, normaliseUrl, decodeEntities } from './lib/feed.mjs';
import { createTagger, extractCves } from './lib/tagger.mjs';

const taxonomy = JSON.parse(await readFile(new URL('../config/taxonomy.json', import.meta.url), 'utf8'));
const sources = JSON.parse(await readFile(new URL('../config/sources.json', import.meta.url), 'utf8'));

test('parses RSS 2.0 with CDATA and encoded HTML', () => {
  const xml = `<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>
    <item><title><![CDATA[Hello & <b>world</b>]]></title><link>https://ex.com/a</link>
    <pubDate>Mon, 01 Dec 2025 10:00:00 GMT</pubDate>
    <description>&lt;p&gt;Fish &amp;amp; chips&lt;/p&gt;</description></item></channel></rss>`;
  const { format, items } = parseFeed(xml);
  assert.equal(format, 'rss');
  assert.equal(items.length, 1);
  assert.equal(items[0].title, 'Hello & world');
  assert.equal(items[0].link, 'https://ex.com/a');
  assert.equal(items[0].summary, 'Fish & chips');
  assert.equal(items[0].date, '2025-12-01T10:00:00.000Z');
});

test('parses Atom and prefers rel=alternate link', () => {
  const xml = `<feed xmlns="http://www.w3.org/2005/Atom"><title>F</title>
    <entry><title type="html">A &amp;amp; B</title>
      <link rel="replies" href="https://ex.com/c"/><link rel="alternate" href="https://ex.com/p"/>
      <updated>2025-12-02T08:00:00Z</updated><content type="html">&lt;div&gt;Body&lt;/div&gt;</content></entry></feed>`;
  const { format, items } = parseFeed(xml);
  assert.equal(format, 'atom');
  assert.equal(items[0].title, 'A & B');
  assert.equal(items[0].link, 'https://ex.com/p');
  assert.equal(items[0].summary, 'Body');
});

test('rejects non-feed documents', () => {
  assert.throws(() => parseFeed('<html><body>nope</body></html>'));
  assert.throws(() => parseFeed(''));
});

test('strips scripts and tags from summaries', () => {
  assert.equal(toPlainText('<p>Hi<script>alert(1)</script> there</p>'), 'Hi there');
  assert.equal(decodeEntities('&#x41;&#66;&hellip;'), 'AB…');
});

test('truncates on word boundaries', () => {
  const s = truncate('one two three four five six seven', 15);
  assert.ok(s.length <= 16);
  assert.ok(s.endsWith('…'));
});

test('normalises URLs for de-duplication', () => {
  assert.equal(normaliseUrl('http://www.ex.com/a/?utm_source=x&id=2#top'), 'https://ex.com/a?id=2');
});

test('tags topics and stack with whole-word matching', () => {
  const tag = createTagger(taxonomy);
  const t = tag('Malicious npm package steals GitHub Actions tokens from Kubernetes clusters');
  assert.ok(t.topics.includes('supply-chain'));
  assert.ok(t.topics.includes('secrets'));
  assert.ok(t.stack.includes('node'));
  assert.ok(t.stack.includes('github'));
  assert.ok(t.stack.includes('kubernetes'));
  // "said" must not match "ai"; "awsome" must not match "aws".
  const n = tag('He said the awsome painting was nice');
  assert.ok(!n.topics.includes('ai-security'));
  assert.ok(!n.stack.includes('aws'));
});

test('extracts CVE ids', () => {
  assert.deepEqual(extractCves('cve-2024-3094 and CVE-2024-3094, CVE-2023-44487'), ['CVE-2024-3094', 'CVE-2023-44487']);
});

test('source config is valid', () => {
  const ids = new Set();
  const cats = new Set(['news', 'research', 'vendor', 'cloud', 'advisories', 'releases']);
  for (const s of sources.sources) {
    assert.ok(s.id && !ids.has(s.id), `duplicate or missing id: ${s.id}`);
    ids.add(s.id);
    assert.match(s.url, /^https:\/\//, `${s.id} must use https`);
    assert.ok(cats.has(s.category), `${s.id} has unknown category ${s.category}`);
  }
});

// ---------- ranking, clustering, digest ----------
import { clusterStories, scoreItem, topStories } from './lib/rank.mjs';
import { isoWeek, buildDigest, renderDigestHtml, renderDigestMarkdown } from './lib/digest.mjs';

const mk = (id, title, hoursAgo, extra = {}) => ({
  id, title, url: `https://ex.com/${id}`, source: extra.source || id, sourceName: extra.source || id,
  category: 'news', date: new Date(Date.now() - hoursAgo * 3600000).toISOString(), summary: '', topics: [], stack: [], cves: [], ...extra,
});

test('clusters the same story from different sources', () => {
  const items = [
    mk('a', 'Fortinet warns of FortiWeb authentication bypass exploited in attacks', 1, { source: 's1' }),
    mk('b', 'FortiWeb authentication bypass actively exploited, Fortinet warns admins', 3, { source: 's2' }),
    mk('c', 'New Kubernetes release improves pod scheduling performance', 2, { source: 's3' }),
    mk('d', 'Totally different headline', 4, { source: 's4', cves: ['CVE-2026-1111'] }),
    mk('e', 'Another unrelated story', 5, { source: 's5', cves: ['CVE-2026-1111'] }),
  ].sort((x, y) => y.date.localeCompare(x.date));
  clusterStories(items);
  const by = Object.fromEntries(items.map((i) => [i.id, i]));
  assert.equal(by.a.cluster, by.b.cluster);
  assert.notEqual(by.a.cluster, by.c.cluster);
  assert.equal(by.d.cluster, by.e.cluster, 'shared CVE clusters');
  assert.equal(by.a.coverage, 1);
  assert.equal(by.c.coverage, 0);
  const lead = by[by.a.cluster];
  assert.equal(lead.alsoIn.length, 1);
});

test('scores exploited, widely covered stories above routine ones', () => {
  const now = Date.now();
  const hot = mk('h', 'x', 6, { kev: true, coverage: 3, cves: ['CVE-1'] });
  const routine = mk('r', 'y', 1, { category: 'vendor' });
  assert.ok(scoreItem(hot, now) > scoreItem(routine, now));
  const old = mk('o', 'z', 200, { kev: true, coverage: 3 });
  assert.ok(scoreItem(old, now) < scoreItem(routine, now), 'stale stories decay');
});

test('topStories returns one entry per cluster', () => {
  const items = [mk('a', 'Same story about ExampleGate exploitation wave', 1, { source: 's1' }), mk('b', 'Same story about ExampleGate exploitation wave hits', 2, { source: 's2' }), mk('c', 'Other news item here today', 3)];
  clusterStories(items);
  for (const it of items) it.score = scoreItem(it);
  const top = topStories(items);
  assert.equal(top.length, 2);
});

test('computes ISO weeks', () => {
  assert.equal(isoWeek('2026-12-04T23:00:00Z').key, '2026-W49');
  assert.equal(isoWeek('2021-01-01T12:00:00Z').key, '2020-W53');
  assert.equal(isoWeek('2026-12-04T23:00:00Z').start.toISOString(), '2026-11-30T00:00:00.000Z');
});

test('builds and renders a digest safely', () => {
  const w = isoWeek(Date.now());
  const items = [mk('a', 'Evil <script>alert(1)</script> headline', 1, { kev: true, coverage: 2 })];
  clusterStories(items);
  const d = buildDigest(w, {
    items, now: Date.now(), taxonomy,
    kevAll: [{ cve: 'CVE-2099-1', vendor: 'V', product: 'P', name: 'N', dateAdded: new Date().toISOString().slice(0, 10), ransomware: false, url: 'https://ex.com/k' }],
    advisories: [{ id: 'GHSA-1', severity: 'critical', summary: 'S', url: 'javascript:alert(1)', published: new Date().toISOString(), ecosystems: ['npm'] }],
  });
  assert.equal(d.stats.stories, 1);
  assert.equal(d.stats.exploited, 1);
  const html = renderDigestHtml(d, { site: { title: 'T', tagline: 't' }, siteUrl: 'https://ex.com' });
  assert.ok(!html.includes('<script>alert'), 'escapes headlines');
  assert.ok(!html.includes('href="javascript:'), 'blocks non-http links');
  assert.match(renderDigestMarkdown(d, { site: { title: 'T' }, siteUrl: 'https://ex.com' }), /\*\*Top stories\*\*/);
});
