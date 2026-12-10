// Audit code text for cross-site scripting sinks before they ship.
//
// XSS fails in boring, repeatable ways: server strings dropped into innerHTML,
// document.write called with a variable, eval on a template string, React's
// dangerouslySetInnerHTML without a sanitizer in sight, jQuery .html() fed a
// variable, and location/search data concatenated straight into markup.
//
// It reads text. It does not do data-flow analysis, so it cannot know whether
// a variable was escaped three functions away. A nearby escape/sanitize/
// DOMPurify mention suppresses the finding; the README says so plainly: a
// clean report means "no obvious unguarded sink", not "not exploitable".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const guarded = (line) =>
  /escape|sanitiz|encodeHTML|encodeURI|DOMPurify|textContent|innerText/i.test(line);

export const RULES = [
  {
    id: "X001",
    severity: "high",
    title: "Assignment to innerHTML",
    test(ctx) {
      const lines = linesWith(ctx.text, /\.innerHTML\s*=[^=]/);
      const real = lines.filter((n) => !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use textContent for text, or sanitize with DOMPurify before assigning innerHTML; raw strings become executable markup.",
  },
  {
    id: "X002",
    severity: "high",
    title: "document.write / writeln with an argument",
    test(ctx) {
      const lines = linesWith(ctx.text, /document\.(write|writeln)\s*\(.+\)/);
      const real = lines.filter((n) => !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Build DOM nodes explicitly instead of document.write; anything interpolated into it runs as markup.",
  },
  {
    id: "X003",
    severity: "high",
    title: "eval / Function constructor on a string",
    test(ctx) {
      const lines = linesWith(ctx.text, /\beval\s*\(|new\s+Function\s*\(/);
      return lines.length ? `line(s) ${lines.slice(0, 6).join(", ")}` : null;
    },
    fix: "Do not eval strings. Parse data with JSON.parse and dispatch with a lookup table; eval turns data into code.",
  },
  {
    id: "X004",
    severity: "high",
    title: "dangerouslySetInnerHTML without a sanitizer nearby",
    test(ctx) {
      const lines = linesWith(ctx.text, /dangerouslySetInnerHTML/);
      if (!lines.length) return null;
      if (/DOMPurify|sanitiz|xss-clean/i.test(ctx.text)) return null;
      return `line(s) ${lines.slice(0, 6).join(", ")}`;
    },
    fix: "Pass the HTML through DOMPurify (or an equivalent sanitizer) before dangerouslySetInnerHTML; the name is a warning, not a guard.",
  },
  {
    id: "X005",
    severity: "medium",
    title: "jQuery .html() called with a variable",
    test(ctx) {
      const lines = linesWith(ctx.text, /\.html\s*\(\s*[A-Za-z$_]/);
      const real = lines.filter((n) => !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use .text() for text; .html(variable) parses the value as markup exactly like innerHTML.",
  },
  {
    id: "X006",
    severity: "medium",
    title: "URL/location data concatenated into markup",
    test(ctx) {
      const lines = linesWith(ctx.text, /location\.(search|hash|href)|URLSearchParams/);
      const sink = lines.filter((n) => /\+|\$\{|innerHTML|html\(|write/i.test(textLine(ctx.text, n)));
      const real = sink.filter((n) => !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Treat query/hash values as untrusted input: encode before inserting into markup, never concatenate raw.",
  },
  {
    id: "X007",
    severity: "low",
    title: "Template literal assigned toward the DOM",
    test(ctx) {
      const lines = linesWith(ctx.text, /`[^`]*\$\{[^}]+\}[^`]*`/);
      const sink = lines.filter((n) => /innerHTML|html\(|write|insertAdjacentHTML/i.test(textLine(ctx.text, n)));
      const real = sink.filter((n) => !guarded(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Escape interpolated values (or sanitize the assembled string) before it reaches the DOM; template literals do not escape.",
  },
  {
    id: "X008",
    severity: "low",
    title: "Example marker suggests fixture, not live code",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (PAYLOAD|XSS)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking sinks that tests never exercise.",
  },
];

export function auditText(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text };
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "xsscheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `xsscheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
