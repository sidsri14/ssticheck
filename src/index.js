// Audit template code text — Flask/Jinja2, EJS, ERB, Handlebars, string
// -built renders — for the shapes behind server-side template injection:
// user input reaching template source, f-string/ concatenated renders,
// unescaped outputs, and probe payloads left in fixtures.
//
// It reads text with line-scoped regexes — no template is rendered, no
// expression is evaluated, no server runs. A comment marker or an exempt
// tag suppresses the finding. The README says so plainly: a clean report
// means "no obvious SSTI shape", not "rendering is safe".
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
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /ssticheck:ignore|intentional|exempt/i.test(line);

export const RULES = [
  {
    id: "S001",
    severity: "high",
    title: "render_template_string with built string",
    test(ctx) {
      const lines = linesWith(ctx.text, /render_template_string\s*\(\s*f["']|render_template_string\s*\([^)]*\.format\s*\(|render_template_string\s*\([^)]*%/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Render a fixed template file with context variables; render_template_string on a built string compiles attacker input as code.",
  },
  {
    id: "S002",
    severity: "high",
    title: "Template constructed from request input",
    test(ctx) {
      const lines = linesWith(ctx.text, /Template\s*\(\s*(req|request|input|user_input|params|query|body|form)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Never feed request data to Template()/Environment.from_string(); select from a fixed set of templates instead.",
  },
  {
    id: "S003",
    severity: "high",
    title: "Unescaped EJS/ERB output of request data",
    test(ctx) {
      const lines = linesWith(ctx.text, /<%-\s*(req|request|user|input|params|query|body)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use escaped output (<%= %>) for anything request-derived; <%- %> emits raw markup and script straight into the page.",
  },
  {
    id: "S004",
    severity: "medium",
    title: "Triple-stash of request data (Handlebars)",
    test(ctx) {
      const lines = linesWith(ctx.text, /\{\{\{\s*(req|request|user|input|params|query|body)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use double-stash {{ }} for request data; {{{ }}} skips escaping and passes markup through.",
  },
  {
    id: "S005",
    severity: "medium",
    title: "String concatenation into render call",
    test(ctx) {
      const lines = linesWith(ctx.text, /render\w*\s*\([^)]*\+\s*req/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Pass values as render context, not string parts; concatenation puts request text inside the template source.",
  },
  {
    id: "S006",
    severity: "medium",
    title: "Render source taken from request",
    test(ctx) {
      const lines = linesWith(ctx.text, /(ejs\.render|render)\s*\(\s*req\.(query|body|params)/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Map request keys to fixed templates on the server; rendering req.query.tpl lets the caller choose (and write) the source.",
  },
  {
    id: "S007",
    severity: "low",
    title: "SSTI probe payload in file",
    test(ctx) {
      const lines = linesWith(ctx.text, /\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Remove probe strings before shipping; {{7*7}} in a template is a live detector for anyone who finds the page.",
  },
  {
    id: "S008",
    severity: "low",
    title: "Example marker suggests fixture, not live rendering",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (TEMPLATE|PAYLOAD)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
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
    schema: "ssticheck/report/v1",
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
    `ssticheck ${report.schema} lines=${report.lines}`,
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
