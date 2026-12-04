// Minimal, dependency-free RSS 2.0 / RSS 1.0 (RDF) / Atom parser.
// It is deliberately forgiving: feeds in the wild are messy.

const ENTITIES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
  hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’',
  ldquo: '“', rdquo: '”', copy: '©', reg: '®', trade: '™', bull: '•',
};

export function decodeEntities(str = '') {
  return str.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, code) => {
    if (code[0] === '#') {
      const n = code[1].toLowerCase() === 'x' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      try { return Number.isFinite(n) ? String.fromCodePoint(n) : m; } catch { return m; }
    }
    return ENTITIES[code.toLowerCase()] ?? m;
  });
}

function stripCdata(str = '') {
  return str.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
}

/** Turn an HTML/XML fragment into clean single-line plain text. */
export function toPlainText(str = '') {
  let s = stripCdata(str);
  // Content may be entity-encoded HTML (common in RSS); decode once, strip tags, decode again.
  s = decodeEntities(s);
  s = s.replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ');
  s = s.replace(/<[^>]+>/g, ' ');
  s = decodeEntities(s);
  return s.replace(/\s+/g, ' ').trim();
}

/** Truncate on a word boundary. */
export function truncate(str, max) {
  if (!str || str.length <= max) return str || '';
  const cut = str.slice(0, max);
  const lastSpace = cut.lastIndexOf(' ');
  return (lastSpace > max * 0.6 ? cut.slice(0, lastSpace) : cut).replace(/[\s,.;:–—-]+$/, '') + '…';
}

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

/** Get inner content of the first <tag> (namespace-prefixed variants allowed). */
function tagContent(block, names) {
  for (const name of names) {
    const re = new RegExp(`<${escapeRe(name)}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${escapeRe(name)}>`, 'i');
    const m = block.match(re);
    if (m) return m[1];
  }
  return '';
}

function attr(tag, name) {
  const m = tag.match(new RegExp(`\\s${escapeRe(name)}\\s*=\\s*("([^"]*)"|'([^']*)')`, 'i'));
  return m ? decodeEntities(m[2] ?? m[3] ?? '') : '';
}

function atomLink(block) {
  const links = block.match(/<link\b[^>]*\/?>/gi) || [];
  let fallback = '';
  for (const l of links) {
    const rel = attr(l, 'rel');
    const href = attr(l, 'href');
    if (!href) continue;
    if (!rel || rel === 'alternate') return href;
    if (!fallback) fallback = href;
  }
  return fallback;
}

function parseDate(str) {
  if (!str) return null;
  const d = new Date(toPlainText(str));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function splitBlocks(xml, tag) {
  const re = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(xml))) out.push(m[1]);
  return out;
}

/**
 * Parse a feed document into a list of { title, link, date, summary }.
 * Returns { format, title, items }.
 */
export function parseFeed(xml) {
  if (typeof xml !== 'string' || !xml.trim()) throw new Error('Empty feed body');
  const head = xml.slice(0, 2000).toLowerCase();
  if (!head.includes('<rss') && !head.includes('<feed') && !head.includes('<rdf') && !head.includes('<channel')) {
    throw new Error('Not an RSS/Atom document');
  }

  const isAtom = /<feed[\s>]/i.test(xml) && /<entry[\s>]/i.test(xml);
  const items = [];

  if (isAtom) {
    for (const block of splitBlocks(xml, 'entry')) {
      items.push({
        title: toPlainText(tagContent(block, ['title'])),
        link: atomLink(block).trim(),
        date: parseDate(tagContent(block, ['published', 'updated', 'dc:date'])),
        summary: toPlainText(tagContent(block, ['summary', 'content', 'media:description'])),
        id: toPlainText(tagContent(block, ['id'])),
      });
    }
    return { format: 'atom', title: toPlainText(tagContent(xml.split(/<entry[\s>]/i)[0], ['title'])), items };
  }

  for (const block of splitBlocks(xml, 'item')) {
    let link = toPlainText(tagContent(block, ['link']));
    if (!link) link = atomLink(block);
    const guid = toPlainText(tagContent(block, ['guid']));
    if (!link && /^https?:\/\//.test(guid)) link = guid;
    items.push({
      title: toPlainText(tagContent(block, ['title'])),
      link: link.trim(),
      date: parseDate(tagContent(block, ['pubDate', 'dc:date', 'published', 'updated'])),
      summary: toPlainText(tagContent(block, ['description', 'content:encoded', 'summary'])),
      id: guid,
    });
  }
  return { format: 'rss', title: toPlainText(tagContent(xml.split(/<item[\s>]/i)[0], ['title'])), items };
}

/** Normalise a URL for de-duplication: drop tracking params, fragments, trailing slashes. */
export function normaliseUrl(url) {
  try {
    const u = new URL(url);
    u.hash = '';
    for (const key of [...u.searchParams.keys()]) {
      if (/^(utm_|fbclid|gclid|mc_|ref$|source$)/i.test(key)) u.searchParams.delete(key);
    }
    u.hostname = u.hostname.replace(/^www\./, '');
    u.protocol = 'https:';
    if (u.pathname.length > 1 && u.pathname.endsWith('/')) u.pathname = u.pathname.slice(0, -1);
    return u.toString().replace(/\/$/, '');
  } catch {
    return url;
  }
}

export function normaliseTitle(title = '') {
  return title.toLowerCase().replace(/[^a-z0-9 ]+/g, ' ').replace(/\s+/g, ' ').trim();
}
