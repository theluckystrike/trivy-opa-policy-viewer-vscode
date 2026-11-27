'use strict';
// Offline parser and static auditor for *.rego, trivy.yaml, .trivyignore and conftest.toml.
// Pure JavaScript, zero network or child_process calls.

function detectFormat(text, fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.rego') || /^\s*package\s+[a-zA-Z0-9_.-]+/m.test(text)) return 'OPA Rego Policy';
  if (lower.includes('trivyignore')) return 'Trivy Ignore';
  if (lower.includes('conftest') || lower.endsWith('.toml')) return 'Conftest Config';
  if (lower.includes('trivy') || /^\s*(severity|exit-code|ignore-unfixed|scanners)\s*:/m.test(text)) return 'Trivy Config';
  return 'OPA Rego Policy';
}

function stripQuotes(s) {
  const t = String(s || '').trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) return t.slice(1, -1);
  return t;
}

function isExpiredDate(dateStr, nowMs = Date.now()) {
  const m = String(dateStr || '').match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!m) return false;
  const ts = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  return ts < nowMs;
}

function parsePolicyConfig(bufOrStr, fileName = 'policy.rego', opts = {}) {
  const text = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(text, fileName);
  const nowMs = opts.nowMs || Date.now();

  const rows = [];
  const ruleItems = [];
  const suppressionItems = [];
  const complianceItems = [];
  const findings = [];

  function addFinding(severity, category, rule, line, target, message, rowRef) {
    const f = { severity, category, rule, line, target, message };
    findings.push(f);
    if (rowRef) {
      rowRef.findings.push(f);
      if (severity === 'error') rowRef.errorCount += 1;
      else rowRef.warningCount += 1;
      rowRef.risk = rowRef.errorCount > 0 ? 'error' : (rowRef.warningCount > 0 ? 'warning' : 'ok');
    }
  }

  function pushRow({ line, name, scope, kind, value, security = 'ok', badge = '', raw = '', attrs = {} }) {
    const r = {
      index: rows.length,
      line,
      name,
      scope,
      kind,
      value,
      security,
      badge: badge || kind,
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      raw,
      findings: [],
      attrs,
    };
    rows.push(r);
    return r;
  }

  if (format === 'OPA Rego Policy') {
    let pkgName = '';
    let hasRegoV1 = false;
    let hasDefaultAllowFalse = false;
    let hasDenyOrViolation = false;

    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const lineNum = i + 1;

      const pkgM = trimmed.match(/^package\s+([a-zA-Z0-9_.-]+)/);
      if (pkgM) {
        pkgName = pkgM[1];
        pushRow({
          line: lineNum, name: `package ${pkgName}`, scope: 'Rego', kind: 'rule', value: pkgName,
          security: 'ok', badge: 'package', raw: rawLine, attrs: { directive: 'package', package: pkgName },
        });
        ruleItems.push({ line: lineNum, name: pkgName, effect: 'package', scope: 'Namespace', detail: `OPA package ${pkgName}` });
        continue;
      }

      const impM = trimmed.match(/^import\s+(.+)$/);
      if (impM) {
        const imp = impM[1].replace(/\s+#.*$/, '').trim();
        if (imp === 'rego.v1') hasRegoV1 = true;
        pushRow({
          line: lineNum, name: `import ${imp}`, scope: pkgName || 'Rego', kind: 'general', value: imp,
          security: 'ok', badge: 'import', raw: rawLine, attrs: { directive: 'import', target: imp },
        });
        continue;
      }

      const defM = trimmed.match(/^default\s+([a-zA-Z0-9_]+)\s*(?::=|=)\s*(.+)$/);
      if (defM) {
        const rName = defM[1];
        const rVal = defM[2].replace(/\s+#.*$/, '').trim();
        const isAllowTrue = /^allow$/i.test(rName) && /^true$/i.test(rVal);
        if (/^allow$/i.test(rName) && /^false$/i.test(rVal)) hasDefaultAllowFalse = true;
        const row = pushRow({
          line: lineNum, name: `default ${rName}`, scope: pkgName || 'Rego', kind: 'compliance', value: rVal,
          security: isAllowTrue ? 'default-open' : 'default-closed', badge: 'default', raw: rawLine,
          attrs: { rule: rName, defaultValue: rVal },
        });
        ruleItems.push({ line: lineNum, name: `default ${rName}`, effect: isAllowTrue ? 'allow (default-open)' : 'default', scope: pkgName || 'Rego', detail: `default ${rName} = ${rVal}` });
        if (isAllowTrue) {
          complianceItems.push({ line: lineNum, key: `default ${rName}`, status: 'default-open', risk: 'error', area: 'Access Control', detail: 'default allow = true permits requests unless explicitly denied.' });
          addFinding('error', 'Access Control', 'rego-default-allow-true', lineNum, `default ${rName}`, 'default allow = true is fail-open; prefer default allow = false.', row);
        } else {
          complianceItems.push({ line: lineNum, key: `default ${rName}`, status: 'fail-closed', risk: 'ok', area: 'Access Control', detail: `Defaults to ${rVal}.` });
        }
        continue;
      }

      const ruleM = trimmed.match(/^(allow|deny|warn|violation|exception|has_[a-zA-Z0-9_]+|is_[a-zA-Z0-9_]+|[a-zA-Z_][a-zA-Z0-9_]*)\b(.*)$/);
      if (ruleM && (trimmed.includes(' if ') || trimmed.endsWith('{') || trimmed.includes(' contains ') || trimmed.includes(':=') || trimmed.includes(' = '))) {
        const rName = ruleM[1];
        const lowerR = rName.toLowerCase();
        if (/^(deny|violation)$/.test(lowerR)) hasDenyOrViolation = true;
        const effect = lowerR === 'allow' ? 'allow' : (/^(deny|violation)$/.test(lowerR) ? 'deny' : (lowerR === 'warn' ? 'warn' : (lowerR === 'exception' ? 'exception' : 'helper')));
        const row = pushRow({
          line: lineNum, name: rName, scope: pkgName || 'Rego', kind: 'rule', value: trimmed.slice(0, 120),
          security: effect === 'deny' ? 'enforcing' : 'ok', badge: effect, raw: rawLine,
          attrs: { rule: rName, effect, package: pkgName || '(none)' },
        });
        ruleItems.push({ line: lineNum, name: rName, effect, scope: pkgName || 'Rego', detail: trimmed.slice(0, 100) });
        if (lowerR === 'allow' && /^allow\s*=\s*true\s*$/.test(trimmed)) {
          addFinding('error', 'Access Control', 'unconditional-allow', lineNum, rName, 'Unconditional allow = true bypasses policy evaluation.', row);
        }
      }
    }

    if (!hasRegoV1) {
      complianceItems.push({ line: 1, key: 'import rego.v1', status: 'missing', risk: 'warning', area: 'OPA Compatibility', detail: 'Missing import rego.v1; required by OPA v1.0+.' });
      addFinding('warning', 'Compatibility', 'missing-rego-v1', 1, 'import rego.v1', 'Add "import rego.v1" for OPA v1.0+ compatibility.');
    } else {
      complianceItems.push({ line: 1, key: 'import rego.v1', status: 'rego-v1', risk: 'ok', area: 'OPA Compatibility', detail: 'Uses OPA v1 syntax (import rego.v1).' });
    }
    if (!hasDefaultAllowFalse && !hasDenyOrViolation) {
      addFinding('warning', 'Access Control', 'no-deny-or-default-closed', 1, pkgName || 'policy', 'Policy defines neither deny/violation rules nor default allow = false.');
    }
  } else if (format === 'Trivy Ignore') {
    let pendingComment = '';
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      const lineNum = i + 1;
      if (!trimmed) { pendingComment = ''; continue; }
      if (trimmed.startsWith('#')) {
        pendingComment = trimmed.replace(/^#+\s*/, '').trim();
        continue;
      }

      // Support both flat .trivyignore ("CVE-2024-1234 exp:2026-12-31 # reason") and .trivyignore.yaml ("- id: CVE-...")
      const idMatch = trimmed.match(/(?:^-\s*id:\s*|^id:\s*|^)(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9-]+|AVD-[A-Z0-9-]+|DS\d+|KSV\d+|CKV_[A-Z0-9_]+)/i);
      if (!idMatch) continue;
      const vulnId = idMatch[1].toUpperCase();
      const expMatch = trimmed.match(/(?:exp|expired_at)\s*:\s*(\d{4}-\d{2}-\d{2})/i);
      const inlineComment = trimmed.includes('#') ? trimmed.slice(trimmed.indexOf('#') + 1).trim() : '';
      const reason = inlineComment || pendingComment;
      pendingComment = '';
      const expDate = expMatch ? expMatch[1] : '';
      const expired = expDate ? isExpiredDate(expDate, nowMs) : false;

      const status = expired ? 'expired' : (expDate ? 'active' : 'no-expiry');
      const risk = expired ? 'error' : (!expDate || !reason ? 'warning' : 'ok');
      const row = pushRow({
        line: lineNum, name: vulnId, scope: 'Trivy Ignore', kind: 'suppression',
        value: `${expDate ? `exp:${expDate}` : 'no expiry'}${reason ? ` · ${reason}` : ''}`,
        security: status, badge: vulnId.startsWith('CVE-') ? 'CVE' : 'ID', raw: rawLine,
        attrs: { id: vulnId, expiry: expDate || '(none)', expired: String(expired), justification: reason || '(missing)' },
      });
      suppressionItems.push({
        line: lineNum, id: vulnId, expiry: expDate || 'none', status, risk,
        reason: reason || 'No justification comment provided',
      });
      if (expired) {
        addFinding('error', 'CVE Hygiene', 'expired-trivyignore-entry', lineNum, vulnId, `Suppressed ${vulnId} expired on ${expDate}; re-evaluate or remediate.`, row);
      } else if (!expDate) {
        addFinding('warning', 'CVE Hygiene', 'missing-suppression-expiry', lineNum, vulnId, `Suppressed ${vulnId} has no exp:YYYY-MM-DD expiry date.`, row);
      }
      if (!reason) {
        addFinding('warning', 'Compliance', 'missing-suppression-reason', lineNum, vulnId, `Suppressed ${vulnId} lacks a justification comment.`, row);
      }
    }
  } else if (format === 'Trivy Config') {
    let hasExitCode = false;
    let severityVal = '';
    let ignoreUnfixed = false;

    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const lineNum = i + 1;
      const kv = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*:\s*(.*)$/);
      if (!kv) continue;
      const k = kv[1];
      const kl = k.toLowerCase();
      const v = stripQuotes(kv[2].replace(/\s+#.*$/, ''));

      const isComp = /^(severity|exit-code|ignore-unfixed|scanners|offline-scan|skip-dirs|skip-files|timeout)$/.test(kl);
      const row = pushRow({
        line: lineNum, name: k, scope: 'Trivy', kind: isComp ? 'compliance' : 'general', value: v || '(block)',
        security: isComp ? 'gate' : 'ok', badge: isComp ? 'gate' : 'config', raw: rawLine,
        attrs: { setting: k, value: v || '(nested)' },
      });

      if (kl === 'exit-code') {
        hasExitCode = true;
        if (v === '0') {
          complianceItems.push({ line: lineNum, key: k, status: 'non-blocking', risk: 'error', area: 'CI Gate', detail: 'exit-code: 0 allows vulnerable builds to pass CI.' });
          addFinding('error', 'CI Gate', 'trivy-non-blocking-exit-code', lineNum, k, 'exit-code is 0; set exit-code: 1 to fail CI on findings.', row);
        } else {
          complianceItems.push({ line: lineNum, key: k, status: 'enforcing', risk: 'ok', area: 'CI Gate', detail: `Fails CI with exit code ${v}.` });
        }
      } else if (kl === 'severity') {
        severityVal = v.toUpperCase();
        const hasCrit = severityVal.includes('CRITICAL');
        const hasHigh = severityVal.includes('HIGH');
        if (!hasCrit || !hasHigh) {
          complianceItems.push({ line: lineNum, key: k, status: 'partial-severity', risk: 'warning', area: 'Severity Gate', detail: `Severity (${v}) omits CRITICAL or HIGH.` });
          addFinding('warning', 'Severity Gate', 'trivy-missing-critical-high', lineNum, k, `Include both CRITICAL and HIGH in Trivy severity (${v}).`, row);
        } else {
          complianceItems.push({ line: lineNum, key: k, status: 'strict', risk: 'ok', area: 'Severity Gate', detail: `Scanning severities: ${v}` });
        }
      } else if (kl === 'ignore-unfixed') {
        ignoreUnfixed = v.toLowerCase() === 'true';
        complianceItems.push({ line: lineNum, key: k, status: ignoreUnfixed ? 'ignoring-unfixed' : 'all-cves', risk: ignoreUnfixed ? 'warning' : 'ok', area: 'Vulnerability Scope', detail: `ignore-unfixed: ${v}` });
        if (ignoreUnfixed) {
          addFinding('warning', 'Vulnerability Scope', 'trivy-ignore-unfixed', lineNum, k, 'ignore-unfixed: true hides zero-day and unpatched CVEs from reports.', row);
        }
      } else if (isComp) {
        complianceItems.push({ line: lineNum, key: k, status: 'configured', risk: 'ok', area: 'Scanner Config', detail: `${k}: ${v || '(list)'}` });
      }
    }
    if (!hasExitCode) {
      addFinding('warning', 'CI Gate', 'trivy-default-exit-code', 1, 'exit-code', 'No exit-code specified; Trivy defaults to exit 0 even when vulnerabilities are found.');
    }
  } else {
    // Conftest TOML
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('[')) continue;
      const lineNum = i + 1;
      const kv = trimmed.match(/^([a-zA-Z0-9_.-]+)\s*=\s*(.+)$/);
      if (!kv) continue;
      const k = kv[1];
      const kl = k.toLowerCase();
      const v = stripQuotes(kv[2].replace(/\s+#.*$/, ''));
      const row = pushRow({
        line: lineNum, name: k, scope: 'Conftest', kind: 'compliance', value: v,
        security: 'gate', badge: 'conftest', raw: rawLine, attrs: { setting: k, value: v },
      });
      if (kl === 'suppress-exceptions' && v.toLowerCase() === 'true') {
        complianceItems.push({ line: lineNum, key: k, status: 'suppressed', risk: 'warning', area: 'Conftest Gate', detail: 'suppress-exceptions = true ignores Rego exception rules.' });
        addFinding('warning', 'Conftest Gate', 'conftest-suppress-exceptions', lineNum, k, 'suppress-exceptions = true disables exception rules.', row);
      } else if (kl === 'fail-on-warn' && v.toLowerCase() === 'false') {
        complianceItems.push({ line: lineNum, key: k, status: 'warn-non-blocking', risk: 'warning', area: 'Conftest Gate', detail: 'fail-on-warn = false allows warning violations to pass CI.' });
        addFinding('warning', 'Conftest Gate', 'conftest-warn-non-blocking', lineNum, k, 'fail-on-warn is false; warnings will not block CI.', row);
      } else {
        complianceItems.push({ line: lineNum, key: k, status: 'configured', risk: 'ok', area: 'Conftest Gate', detail: `${k} = ${v}` });
      }
      if (kl === 'policy' || kl === 'namespaces' || kl === 'namespace') {
        ruleItems.push({ line: lineNum, name: k, effect: 'namespace', scope: 'Conftest', detail: v });
      }
    }
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName },
    totalLines: lines.length,
    rows,
    ruleItems,
    suppressionItems,
    complianceItems,
    findings,
    stats: {
      rowCount: rows.length,
      ruleCount: ruleItems.length,
      suppressionCount: suppressionItems.length,
      complianceCount: complianceItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# OPA Rego & Trivy Policy Security Audit', ''];
  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName} (${parsed.meta.format})`, '');
    out.push(`- Lines: ${parsed.totalLines}`);
    out.push(`- Items: ${parsed.stats.rowCount} (Rules: ${parsed.stats.ruleCount}, Suppressions: ${parsed.stats.suppressionCount}, Compliance Gates: ${parsed.stats.complianceCount})`);
    out.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`, '');
    if (parsed.findings.length) {
      out.push('| Severity | Line | Rule | Target | Message |');
      out.push('| --- | ---: | --- | --- | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity} | ${f.line} | \`${f.rule}\` | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    } else {
      out.push('No static policy or CVE suppression findings detected.', '');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const mapOf = (p) => new Map(p.rows.map((r) => [r.name, r.value]));
  const lMap = mapOf(leftParsed);
  const rMap = mapOf(rightParsed);
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  const added = [];
  const removed = [];
  const changed = [];
  for (const k of keys) {
    if (!lMap.has(k)) added.push({ k, v: rMap.get(k) });
    else if (!rMap.has(k)) removed.push({ k, v: lMap.get(k) });
    else if (lMap.get(k) !== rMap.get(k)) changed.push({ k, a: lMap.get(k), b: rMap.get(k) });
  }
  const out = [
    `# OPA Rego & Trivy Policy Diff: ${leftName} vs ${rightName}`,
    '',
    `- Baseline: \`${leftName}\` (${leftParsed.meta.format}, ${leftParsed.stats.findingErrors} errors, ${leftParsed.stats.findingWarnings} warnings)`,
    `- Target: \`${rightName}\` (${rightParsed.meta.format}, ${rightParsed.stats.findingErrors} errors, ${rightParsed.stats.findingWarnings} warnings)`,
    `- Added: ${added.length} · Removed: ${removed.length} · Changed: ${changed.length}`,
    '',
  ];
  if (changed.length) {
    out.push('## Changed Rules / Settings', '', '| Item | Baseline | Target |', '| --- | --- | --- |');
    for (const c of changed) out.push(`| \`${c.k}\` | \`${c.a}\` | \`${c.b}\` |`);
    out.push('');
  }
  if (added.length) {
    out.push('## Added Items', '');
    for (const a of added) out.push(`- \`${a.k}\`: \`${a.v}\``);
    out.push('');
  }
  if (removed.length) {
    out.push('## Removed Items', '');
    for (const r of removed) out.push(`- \`${r.k}\`: \`${r.v}\``);
    out.push('');
  }
  return out.join('\n');
}

function csvEsc(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,name,scope,kind,value,security,errors,warnings'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.name, r.scope, r.kind, r.value, r.security, r.errorCount, r.warningCount].map(csvEsc).join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# OPA Rego & Trivy Policy Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Items: ${parsed.stats.rowCount}`,
    `- Rules: ${parsed.stats.ruleCount} · Suppressions: ${parsed.stats.suppressionCount}`,
    `- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`,
    '',
    '| Line | Item | Kind | Value | Risk |',
    '| ---: | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | \`${r.name}\` | ${r.kind} | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.risk} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  detectFormat,
  isExpiredDate,
  parsePolicyConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
