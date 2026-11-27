'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  detectFormat,
  isExpiredDate,
  parsePolicyConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
} = require('../src/opaview');
const { PolicyViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('OPA Rego & Trivy Policy View parser', () => {
  it('detects Rego, Trivy Config, Trivy Ignore and Conftest Config formats', () => {
    assert.equal(detectFormat('package authz\nimport rego.v1', 'authz.rego'), 'OPA Rego Policy');
    assert.equal(detectFormat('severity: CRITICAL,HIGH\nexit-code: 1', 'trivy.yaml'), 'Trivy Config');
    assert.equal(detectFormat('CVE-2024-1234 exp:2026-01-01', '.trivyignore'), 'Trivy Ignore');
    assert.equal(detectFormat('policy = "policy"\nfail-on-warn = true', 'conftest.toml'), 'Conftest Config');
  });

  it('parses sample k8s_admission.rego cleanly with zero errors', () => {
    const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'k8s_admission.rego'));
    const p = parsePolicyConfig(buf, 'k8s_admission.rego');
    assert.equal(p.meta.format, 'OPA Rego Policy');
    assert.ok(p.stats.ruleCount >= 4);
    assert.equal(p.stats.findingErrors, 0);
  });

  it('flags default allow = true in Rego and expired/undated CVEs in .trivyignore', () => {
    const badRego = 'package demo\ndefault allow = true\nallow = true\n';
    const p1 = parsePolicyConfig(badRego, 'demo.rego');
    assert.ok(p1.findings.some((f) => f.rule === 'rego-default-allow-true'));
    assert.ok(p1.findings.some((f) => f.rule === 'missing-rego-v1'));

    const badIgnore = 'CVE-2022-0001 exp:2024-01-01 # old waiver\nCVE-2025-9999\n';
    const p2 = parsePolicyConfig(badIgnore, '.trivyignore', { nowMs: Date.UTC(2026, 10, 27) });
    assert.equal(isExpiredDate('2024-01-01', Date.UTC(2026, 10, 27)), true);
    assert.ok(p2.findings.some((f) => f.rule === 'expired-trivyignore-entry'));
    assert.ok(p2.findings.some((f) => f.rule === 'missing-suppression-expiry'));
    assert.ok(p2.findings.some((f) => f.rule === 'missing-suppression-reason'));
  });

  it('flags non-blocking trivy.yaml exit-code: 0 and conftest suppress-exceptions = true', () => {
    const badTrivy = 'severity: LOW,MEDIUM\nexit-code: 0\nignore-unfixed: true\n';
    const p1 = parsePolicyConfig(badTrivy, 'trivy.yaml');
    assert.ok(p1.findings.some((f) => f.rule === 'trivy-non-blocking-exit-code'));
    assert.ok(p1.findings.some((f) => f.rule === 'trivy-missing-critical-high'));
    assert.ok(p1.findings.some((f) => f.rule === 'trivy-ignore-unfixed'));

    const badConf = 'policy = "p"\nfail-on-warn = false\nsuppress-exceptions = true\n';
    const p2 = parsePolicyConfig(badConf, 'conftest.toml');
    assert.ok(p2.findings.some((f) => f.rule === 'conftest-suppress-exceptions'));
    assert.ok(p2.findings.some((f) => f.rule === 'conftest-warn-non-blocking'));
  });

  it('builds view model, audit markdown, diff markdown, CSV and strict CSP HTML', () => {
    const a = parsePolicyConfig(fs.readFileSync(path.join(__dirname, '..', 'samples', 'k8s_admission.rego')), 'k8s_admission.rego');
    const b = parsePolicyConfig(fs.readFileSync(path.join(__dirname, '..', 'samples', 'trivy.yaml')), 'trivy.yaml');
    const vm = new PolicyViewModel(a, 'k8s_admission.rego', 400);
    assert.ok(vm.count() > 0);
    vm.setFilter({ kind: 'rule' });
    assert.ok(vm.count() >= 3);
    assert.ok(buildAuditMarkdown([{ fileName: 'k8s_admission.rego', parsed: a }]).includes('OPA Rego & Trivy Policy Security Audit'));
    assert.ok(buildDiffMarkdown('k8s_admission.rego', a, 'trivy.yaml', b).includes('Added'));
    assert.ok(buildInventoryCsv(a).startsWith('line,name,scope,kind,value,security,errors,warnings'));
    assert.ok(csp('vscode-webview:', 'xyz').includes("default-src 'none'"));
    assert.ok(editorHtml({ cspSource: 'vscode-webview:', script: 'a.js', styleUri: 'a.css', title: 'k8s_admission.rego', nonce: 'xyz' }).includes('nonce-xyz'));
  });
});
