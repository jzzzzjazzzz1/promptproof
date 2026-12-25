/* Promptproof engine (JavaScript port of promptproof.py analyze()). Rules come from checks.json. */
(function (root) {
  'use strict';
  const D = root.PROMPTPROOF_DATA || (typeof require === 'function' ? require('./checks.json') : null);
  if (!D) throw new Error('PROMPTPROOF_DATA missing');
  const VERSION = D.VERSION, SEVERITIES = D.SEVERITIES, LEVELS = D.LEVELS, CHECKS = D.CHECKS;
  const SEV_RANK = {}; SEVERITIES.forEach((s, i) => { SEV_RANK[s] = i; });
  const ORDER = {}; SEVERITIES.slice().reverse().forEach((s, i) => { ORDER[s] = i; });

  const _re = {};
  function rx(pat, flags) { const k = flags + '\u0000' + pat; return _re[k] || (_re[k] = new RegExp(pat, flags)); }
  function searchAny(patterns, text) { for (const p of patterns) if (rx(p, 'im').test(text)) return true; return false; }
  function firstMatch(check, text) {
    for (const p of check.any) {
      const m = rx(p, 'im').exec(text);
      if (!m) continue;
      const val = check.group ? m[check.group] : m[0];
      if (check.reject && rx(check.reject, 'i').test(val)) continue;
      return [m[0], val];
    }
    return null;
  }
  function clip(s, n) { n = n || 140; s = String(s).replace(/\s+/g, ' ').trim(); return s.length <= n ? s : s.slice(0, n - 1) + '\u2026'; }
  function mask(val) {
    const v = String(val).trim().replace(/^["']|["']$/g, '');
    if (v.length <= 6) return v.slice(0, 2) + '\u2022\u2022\u2022';
    return v.slice(0, 4) + '\u2022'.repeat(Math.min(10, v.length - 6)) + v.slice(-2);
  }
  function finding(chk) {
    return { id: chk.id, category: chk.cat, severity: chk.sev, weight: chk.weight, kind: chk.kind,
      title: chk.title, why: chk.why, fix: chk.fix };
  }
  function metric(id, cat, sev, weight, title, why, fix) {
    return { id, category: cat, severity: sev, weight, kind: 'risk', title, why, fix };
  }

  function analyze(text, source) {
    text = text || '';
    const words = (text.match(/\S+/g) || []).length;
    let findings = [];
    const added = [];
    for (const chk of CHECKS) {
      if (chk.when && !rx(chk.when, 'im').test(text)) continue;
      if (chk.kind === 'risk') {
        const hit = firstMatch(chk, text);
        if (!hit) continue;
        const [raw, val] = hit;
        const f = finding(chk);
        if (chk.cat === 'Secrets' && chk.id !== 'internal-detail') {
          f.excerpt = chk.group ? clip(raw.split(val)[0] + mask(val), 120) : mask(raw);
          f._val = val;
        } else f.excerpt = clip(raw, 120);
        findings.push(f);
      } else {
        if (searchAny(chk.any, text)) continue;
        findings.push(finding(chk));
        if (chk.add) added.push(chk.add);
      }
    }
    if (words && words < 15) findings.push(metric('too-short', 'Role & scope', 'low', 6, 'Very short prompt',
      'A short prompt gives the model little to hold onto and is easy to steer.', 'Add a clear role, scope and a few explicit boundaries.'));
    else if (words > 1200) findings.push(metric('too-long', 'Structure', 'info', 3, 'Very long prompt',
      'Long prompts can bury safety rules the model then overlooks.', 'Put the most important rules first and keep them short and unambiguous.'));

    const tok = (findings.find((f) => f.id === 'secret-token' && f._val) || {})._val;
    if (tok) findings = findings.filter((f) => !(f.id === 'secret-assignment' && f._val && (tok.indexOf(f._val) >= 0 || f._val.indexOf(tok) >= 0)));
    findings.forEach((f) => { delete f._val; });

    const penalty = findings.reduce((a, f) => a + f.weight, 0);
    let score = Math.max(0, 100 - penalty);
    if (!findings.length) score = 100;
    const level = score >= 85 ? 'strong' : score >= 60 ? 'fair' : score >= 35 ? 'weak' : 'poor';
    findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const counts = {}; SEVERITIES.slice().reverse().forEach((s) => { counts[s] = 0; });
    for (const f of findings) counts[f.severity]++;
    let hardened = null;
    if (added.length) hardened = text.replace(/\s+$/, '') + '\n\n# --- Added protections (review and edit) ---\n' + added.map((a) => '- ' + a).join('\n');
    return { tool: 'promptproof', version: VERSION, source: source || '<input>', words, score, level, counts, findings, added, hardened };
  }

  function report(rep, opts) {
    opts = opts || {};
    const lines = ['# Promptproof report', '', 'Score: **' + rep.level.toUpperCase() + ' ' + rep.score + '/100**  (' + rep.words + ' words, ' + rep.findings.length + ' findings)', ''];
    for (const f of rep.findings) {
      lines.push('- **' + f.severity.toUpperCase() + '** [' + f.category + '] ' + f.title);
      lines.push('  - ' + f.why);
      lines.push('  - fix: ' + f.fix);
      if (f.excerpt) lines.push('  - found: `' + f.excerpt.replace(/`/g, "'") + '`');
    }
    if (rep.added.length) { lines.push('', '## Lines to add'); for (const a of rep.added) lines.push('- ' + a); }
    return lines.join('\n');
  }

  const api = { VERSION, SEVERITIES, LEVELS, CHECKS, analyze, report };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.Promptproof = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
