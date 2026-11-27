# OPA Rego & Trivy Policy View for VS Code

Inspect `*.rego`, `trivy.yaml`, `.trivyignore` and `conftest.toml` in VS Code without running OPA, Trivy, Conftest, or any network requests. DevSecOps policy files often hide a `default allow = true` Rego rule, an expired or undated CVE suppression in `.trivyignore`, a non-blocking `exit-code: 0` in `trivy.yaml`, or missing `CRITICAL` severity gates. This extension parses OPA and Trivy policy files statically in plain JavaScript with zero cloud calls.

![OPA Rego & Trivy Policy View showing package and allow-deny rules, suppressed CVE expiry audit, scanner gates and static findings](images/screenshot.png)

## What it opens

- `*.rego` Open Policy Agent policies (`package`, `import`, `default`, `allow`, `deny`, `warn`, `violation`, `exception`, and helper rules).
- `trivy.yaml` and `trivy.yml` scanner configs (`severity`, `exit-code`, `ignore-unfixed`, `scanners`, `skip-dirs`, `skip-files`, `offline-scan`, `timeout`).
- `.trivyignore`, `.trivyignore.yaml` and `.trivyignore.yml` vulnerability and misconfiguration suppressions (CVE IDs, AVD IDs, `exp:` dates, and rationale comments).
- `conftest.toml` policy test runner configs (`policy`, `namespaces`, `combine`, `fail-on-warn`, `suppress-exceptions`, `output`).
- Any matching file via the Command Palette or Explorer context menu (Open in OPA Rego & Trivy Policy View).
- Nothing to install, no OPA or Trivy binary invoked, no cloud or network calls.

## The free part

- Policy summary bar: shows format (`OPA Rego Policy`, `Trivy Config`, `Trivy Ignore`, or `Conftest Config`), line count, item count, rule count, suppression count, compliance checks, and static findings.
- Rules and allow-deny breakdown: lists Rego packages, imports, defaults, allow/deny/warn/violation rules, and Conftest namespaces.
- Suppressed CVE expiry audit: checks `.trivyignore` entries for expired `exp:` dates, missing expiry dates, and missing justification comments.
- Compliance and scanner audit: checks `default allow = true`, missing `import rego.v1`, `trivy.yaml` `exit-code: 0`, missing `CRITICAL`/`HIGH` severity gates, and `suppress-exceptions = true`.
- Filterable policy table: search and filter across rules, suppressions, compliance gates, and findings with a side detail panel.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Rego allow/deny, Trivy severity and suppressed CVE expiry audit for one policy file or a folder, compare two Rego, Trivy or Conftest policy files in Markdown, or export Markdown and CSV policy inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Security policy repos mix Rego admission rules, Trivy scanner YAML, and `.trivyignore` exception lists across dozens of files. Reading them in plain text makes it easy to miss an expired CVE waiver, a default-open Rego policy, or a silent `exit-code: 0` in CI. A local visual inspector puts rules, CVE expiry dates, scanner gates and compliance findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-trivy-opa-policy-viewer/](https://vscode.zovo.one/extensions/zovo-trivy-opa-policy-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
