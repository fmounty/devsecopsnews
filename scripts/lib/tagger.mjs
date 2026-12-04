// Keyword tagger: compiles taxonomy keyword lists into whole-word regexes.

function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function compile(group) {
  return Object.entries(group).map(([id, def]) => ({
    id,
    re: new RegExp(`(?<![a-z0-9])(?:${def.keywords.map(escapeRe).join('|')})(?![a-z0-9])`, 'i'),
  }));
}

export function createTagger(taxonomy) {
  const topics = compile(taxonomy.topics);
  const stack = compile(taxonomy.stack);
  return function tag(text) {
    return {
      topics: topics.filter((t) => t.re.test(text)).map((t) => t.id),
      stack: stack.filter((t) => t.re.test(text)).map((t) => t.id),
    };
  };
}

export function extractCves(text = '') {
  return [...new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase()))];
}
