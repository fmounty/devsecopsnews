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
