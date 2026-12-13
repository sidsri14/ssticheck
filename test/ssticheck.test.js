import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `from flask import render_template
return render_template("hello.html", name=name)`;

test("a fixed template render produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("S001 flags built template strings", () => {
  assert.equal(hit(`return render_template_string(f"hi {name}")`, "S001"), 1);
  assert.equal(hit(clean(), "S001"), 0);
});

test("S002 flags Template from input", () => {
  assert.equal(hit(`t = Template(request.args.get("t"))`, "S002"), 1);
  assert.equal(hit(clean(), "S002"), 0);
});

test("S003 flags unescaped EJS output", () => {
  assert.equal(hit(`<p><%- req.query.name %></p>`, "S003"), 1);
  assert.equal(hit(clean(), "S003"), 0);
});

test("S004 flags triple-stash of input", () => {
  assert.equal(hit(`{{{req.body.html}}}`, "S004"), 1);
  assert.equal(hit(clean(), "S004"), 0);
});

test("S005 flags concatenation into render", () => {
  assert.equal(hit(`render("t" + req.args["x"])`, "S005"), 1);
  assert.equal(hit(clean(), "S005"), 0);
});

test("S006 flags render of request source", () => {
  assert.equal(hit(`ejs.render(req.query.tpl, {})`, "S006"), 1);
  assert.equal(hit(clean(), "S006"), 0);
});

test("S007 flags probe payloads", () => {
  assert.equal(hit(`{{7*7}}`, "S007"), 1);
  assert.equal(hit(clean(), "S007"), 0);
});

test("S008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "S008"), 1);
  assert.equal(hit(clean(), "S008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`// t = Template(request.args.get("t"))`, "S002"), 0);
  assert.equal(hit(`# return render_template_string(f"hi {name}")`, "S001"), 0);
});

test("one file can raise several findings", () => {
  const bad = `t = Template(request.args.get("t"))\n{{7*7}}\n// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("S002"));
  assert.ok(rules.includes("S007"));
  assert.ok(rules.includes("S008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`t = Template(request.args.get("t"))`));
  assert.match(text, /S002/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["S001", "S002", "S003", "S004", "S005", "S006", "S007", "S008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
