# Security Audit Records

This folder is the single place to record security audits, scans, and reviews of Autentico.
If you (human or agent) perform any security assessment — automated scan, manual pentest,
spec-compliance review, or AI code review — store the results here.

## File naming

```
YYYY-MM-DD-<auditor>-<type>.md
```

- **Date** — when the audit was performed (not when the file was written).
- **Auditor** — the tool name (`owasp-zap`, `sectool`) or, for AI agent reviews, the
  exact model that performed it (e.g. `claude-fable-5`, `claude-opus-4-8`). Never just
  "claude-code" or "ai" — the model matters for judging the review's depth later.
- **Type** — `scan`, `audit`, `security-review`, `conformance`, `pentest`.

Examples: `2026-04-03-owasp-zap-scan.md`, `2026-06-10-claude-fable-5-security-review.md`

## Required content

Every audit file must start with this header table:

| Field | Value |
|---|---|
| Date | YYYY-MM-DD |
| Auditor | tool/model + version, and who ran it |
| Commit audited | short hash of HEAD at audit time |
| Scope | what was covered (endpoints, packages, dimensions) |

Then:

1. **Findings** — a table with severity (CRITICAL/HIGH/MEDIUM/LOW), description,
   location (`file:line` for code findings), and **status** (open / fixed in PR #N / accepted risk).
2. **What passed** — list what was tested and found clean. This is as important as the
   findings: it tells the next auditor what not to re-test.
3. **False positives** (if any) — claims that were investigated and disproved, with evidence.
   Prevents the next audit from re-raising them.

## Rules for agents

- **Never delete or rewrite past audit files.** They are point-in-time records. If a finding
  is fixed later, update its **status** cell (with the PR number) — leave the finding text intact.
- **Always record the commit hash.** A finding without a commit is unverifiable later.
- Before starting a new audit, **read the existing files here** to avoid duplicating
  effort — re-test only what changed since the recorded commit, plus anything new.
- Cross-reference, don't duplicate: spec-compliance detail lives in `rfc/rfc.md`,
  OIDC conformance issues in `openid.md`, CVE-mapped regression tests in
  `tests/security/CVE_REFERENCE.md`. Link to them; summarize only.
- If a finding leads to a code fix, add a regression test under `tests/security/`
  and reference it in the finding's status.

## Index

| Date | Auditor | Type | Result |
|---|---|---|---|
| 2026-03-24 | OpenID Foundation conformance suite | conformance | ✅ Basic OP plan passed, 15 issues documented |
| 2026-04-03 | OWASP ZAP | scan | 0 FAIL / 112 PASS / 4 WARN after fixes (PR #146) |
| 2026-04-08 | sectool MCP + Claude Code | audit | 5 findings (1 HIGH), all fixed; 23 passed tests |
| 2026-04-23 | claude-opus-4-6 | cve-test-audit | 45 CVE-derived attack tests, all passed, no code changes needed (PR #252) |
| 2026-05-09 | claude-sonnet-4-6 / claude-opus-4-6 | compliance-review | 13-phase item-by-item spec review (2026-03-28 → 05-09), all specs annotated + tested (see `rfc/rfc.md`) |
| 2026-06-10 | claude-fable-5 | security-review | 4 open hardening items, 2 false positives disproved |
| 2026-10-20 | claude-opus-5-5 | security-review | 21 findings (4 HIGH, 8 MEDIUM, 9 LOW), issues #462-#482 |
| 2026-10-21 | claude-opus-5-5 | compliance-review | 14 OIDC/OAuth spec findings (1 HIGH, 4 MEDIUM, 9 LOW), issues #511-#523 + #471 |
| 2026-10-22 | claude-opus-5-5 | pentest | Black-box pre-release test of the binary: 15 findings (1 MEDIUM, 14 LOW), issues #539-#553; all prior fixes held; upgrades, races and crash recovery clean |
| 2026-11-10 | gpt-6-astra + govulncheck v1.1.4 | security-review | Incremental review: unsupported Go build line (MEDIUM), reproduced CSRF scheme-check weakness (LOW); targeted regressions passed; scanner alerts separately qualified |
| 2026-12-11 | [gpt-6](2026-12-11-gpt-6-security-review.md) | security-review | 3 LOW findings covering invitation and client policy audit records and pending logout work. Local HTTP checks covered RS256/bcrypt and ML-DSA-65/Argon2id. |

Keep this index updated when adding a file.
