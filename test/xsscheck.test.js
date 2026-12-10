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

const clean = () => `const el = document.createElement('div');
el.textContent = user.name;
document.body.appendChild(el);
const data = JSON.parse(payload);
dispatch[data.type];`;

test("a clean file produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("X001 flags innerHTML assignment but not sanitized lines", () => {
  assert.equal(hit(`el.innerHTML = userInput;`, "X001"), 1);
  assert.equal(hit(`el.innerHTML = DOMPurify.sanitize(userInput);`, "X001"), 0);
  assert.equal(hit(clean(), "X001"), 0);
});

test("X002 flags document.write with an argument", () => {
  assert.equal(hit(`document.write('<p>' + name + '</p>');`, "X002"), 1);
  assert.equal(hit(clean(), "X002"), 0);
});

test("X003 flags eval and Function constructor", () => {
  assert.equal(hit(`eval('do_' + action);`, "X003"), 1);
  assert.equal(hit(`const f = new Function('a', body);`, "X003"), 0 + 1);
  assert.equal(hit(clean(), "X003"), 0);
});

test("X004 flags dangerouslySetInnerHTML without sanitizer", () => {
  assert.equal(hit(`<div dangerouslySetInnerHTML={{__html: bio}} />`, "X004"), 1);
  assert.equal(hit(`import DOMPurify from 'dompurify';\n<div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(bio)}} />`, "X004"), 0);
});

test("X005 flags jQuery .html(variable)", () => {
  assert.equal(hit(`$('#out').html(userComment);`, "X005"), 1);
  assert.equal(hit(`$('#out').html('<b>static</b>');`, "X005"), 0);
  assert.equal(hit(clean(), "X005"), 0);
});

test("X006 flags location data concatenated into markup", () => {
  assert.equal(hit(`el.innerHTML = location.search.slice(1);`, "X006"), 1);
  assert.equal(hit(`box.innerHTML = '<p>' + new URLSearchParams(location.search).get('q') + '</p>';`, "X006"), 1);
  assert.equal(hit(clean(), "X006"), 0);
});

test("X007 flags template literals reaching the DOM", () => {
  assert.equal(hit("el.innerHTML = `<p>${name}</p>`;", "X007"), 1);
  assert.equal(hit("el.innerHTML = escapeHtml(`<p>${name}</p>`);", "X007"), 0);
  assert.equal(hit(clean(), "X007"), 0);
});

test("X008 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "X008"), 1);
  assert.equal(hit(clean(), "X008"), 0);
});

test("one file can raise several findings", () => {
  const bad = `el.innerHTML = input;\ndocument.write('<p>' + name + '</p>');\neval(action);`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("X001"));
  assert.ok(rules.includes("X002"));
  assert.ok(rules.includes("X003"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`el.innerHTML = userInput;`));
  assert.match(text, /X001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["X001", "X002", "X003", "X004", "X005", "X006", "X007", "X008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
