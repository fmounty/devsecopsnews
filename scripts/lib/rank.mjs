// Story clustering and ranking.
//
// Clustering: two stories are "the same story" if, within a 3-day window, they
// share a CVE id or their headlines share enough significant words.
// Ranking: score = recency decay × (1 + bonuses for exploited CVEs, multi-source
// coverage, advisory-type sources and vulnerability topics).

const STOP = new Set(`about after again against also among amid another any are around back been before being
between both but can cannot could does doing down during each even every from further have having here
into its itself just like look made make many more most much must near need new news next only other
over own same says said should since some still such than that the their them then there these they
this those through under until upon very via was were what when where which while who whom why will
with within without would your you how now get gets got use used using week today year years day days
first last latest update updates report reports reveals warns warning says new adds added fix fixes
fixed patch patches patched security attack attacks attackers hackers flaw flaws vulnerability
vulnerabilities critical exploit exploited exploits`.split(/\s+/));

const WINDOW_MS = 3 * 86400000;

export function signature(item) {
  const words = (item.title || '')
    .toLowerCase()
    .replace(/cve-\d{4}-\d{4,7}/g, ' ')
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 4 && !STOP.has(w) && !/^\d+$/.test(w));
  return new Set(words);
}

function similar(a, b) {
  if (a.cves.some((c) => b.cves.includes(c))) return true;
  let shared = 0;
  for (const w of a.sig) if (b.sig.has(w)) shared++;
  if (shared < 3) return false;
  const union = a.sig.size + b.sig.size - shared;
  return shared / union >= 0.4;
}

/**
 * Mutates items: sets `cluster` (id of the cluster's lead story), `coverage`
 * (number of *other* sources covering the story) and `alsoIn` on lead stories.
 * Items must be sorted newest first.
 */
export function clusterStories(items) {
  const news = items.filter((i) => i.category !== 'releases');
  const nodes = news.map((it) => ({ it, cves: it.cves || [], sig: signature(it), t: new Date(it.date).getTime() }));
  const parent = nodes.map((_, i) => i);
  const find = (i) => (parent[i] === i ? i : (parent[i] = find(parent[i])));

  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      if (nodes[i].t - nodes[j].t > WINDOW_MS) break; // sorted newest first
      if (similar(nodes[i], nodes[j])) parent[find(j)] = find(i);
    }
  }

  const groups = new Map();
  nodes.forEach((n, i) => {
    const root = find(i);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(n.it);
  });

  for (const members of groups.values()) {
    // Lead = earliest story from a 'news' source if any, else earliest overall: the original report.
    const sorted = members.slice().sort((a, b) => a.date.localeCompare(b.date));
    const lead = sorted.find((m) => m.category === 'news') || sorted[0];
    const sources = new Set(members.map((m) => m.source));
    for (const m of members) {
      m.cluster = lead.id;
      m.coverage = sources.size - 1;
      delete m.alsoIn;
    }
    if (members.length > 1) {
      const seen = new Set([lead.source]);
      lead.alsoIn = members
        .filter((m) => m !== lead && !seen.has(m.source) && seen.add(m.source))
        .slice(0, 4)
        .map((m) => ({ sourceName: m.sourceName, url: m.url }));
    }
  }
  for (const r of items.filter((i) => i.category === 'releases')) {
    r.cluster = r.id; r.coverage = 0; delete r.alsoIn;
  }
}

const CATEGORY_BONUS = { advisories: 0.5, news: 0.3, research: 0.25, vendor: 0, cloud: 0.1, releases: -0.5 };

export function scoreItem(item, now = Date.now()) {
  const ageH = Math.max(0, (now - new Date(item.date).getTime()) / 3600000);
  const recency = Math.exp(-ageH / 36); // ~halves every 25h
  const bonus = 1
    + (item.kev ? 1.5 : 0)
    + 0.6 * Math.min(item.coverage || 0, 4)
    + (CATEGORY_BONUS[item.category] ?? 0)
    + ((item.topics || []).includes('vulnerability') ? 0.2 : 0)
    + ((item.cves || []).length ? 0.2 : 0);
  return Math.round(recency * bonus * 1000) / 1000;
}

/** Top stories: one per cluster, newest 48h, best score first. */
export function topStories(items, now = Date.now(), n = 7) {
  const cutoff = now - 48 * 3600000;
  const byCluster = new Map();
  for (const it of items) {
    if (it.category === 'releases' || new Date(it.date).getTime() < cutoff) continue;
    const best = byCluster.get(it.cluster);
    if (!best || it.alsoIn || (!best.alsoIn && it.score > best.score)) byCluster.set(it.cluster, it);
  }
  // Rank clusters by their best member's score.
  const clusterScore = new Map();
  for (const it of items) clusterScore.set(it.cluster, Math.max(clusterScore.get(it.cluster) || 0, it.score || 0));
  return [...byCluster.values()]
    .sort((a, b) => clusterScore.get(b.cluster) - clusterScore.get(a.cluster))
    .slice(0, n)
    .map((it) => it.id);
}
