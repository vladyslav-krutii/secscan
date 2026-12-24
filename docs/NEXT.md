# Project status: DONE (2026-11-21)

All six hardening phases are complete; `main` is green. Study notes for
every commit are in `docs/LEARNING.md`; the interview story in
`docs/INTERVIEW.md`; known limits and accepted risks in
`docs/THREAT_MODEL.md`.

| Phase | What | Commits |
|---|---|---|
| 1 | SSRF in `/scan`: allowlist, IP pinning, redirect re-validation, test-first | 453f7dc … 352f4a6 |
| 2 | Abuse protection: rate limit, concurrency cap, deadline, trusted proxies | cd5f592 … 18ea0c5 |
| 3 | Value-based header grading | 09e5db3 … 124ce1d |
| 4 | Supply chain: SHA/digest pins, Gitleaks, Semgrep, pip-audit, Trivy SARIF, SBOM, Cosign keyless | c29a066 … 3eb6331 |
| 5 | Kubernetes: build once, Kustomize by digest, PSA, NetworkPolicy, Kyverno signature check, verify script | d182d06 … 6ba221c |
| 6 | Presentation: README rewrite, docs split, threat model, interview notes, link check | b92aa91 … (this commit) |

**Phase 6 done.**
- b92aa91: deep dives moved to `docs/` (SSRF, ABUSE_PROTECTION, GRADING,
  KUBERNETES, new SUPPLY_CHAIN); stale statements fixed.
- ce3fc93: new test that the internal IP is logged but never returned
  (189 tests); `k8s-verify.sh` also checks the pod from inside (no SA token,
  read-only root FS, uid 10001): 14/14 PASS.
- 9a3c4d9: `docs/THREAT_MODEL.md`, STRIDE per trust boundary, 29 threats →
  control → where → evidence; accepted risks with revisit dates.
- 5253829: `docs/INTERVIEW.md` (Ukrainian): 3-minute story, 4 hardest
  findings, 20 Q&A, demo script.
- 82d63d7, a5229df: README for a 2-minute read with evidence links and an
  architecture diagram (Mermaid edge syntax fixed so it renders on GitHub).

**Link check (2026-11-21).** All relative links and `#anchors` in the 12
Markdown files resolve; badges, screenshots and all three Mermaid diagrams
render on github.com. External links are checked by the **Docs links**
workflow (`.github/workflows/docs.yml`, lychee, weekly + on Markdown change,
separate from CI so it never blocks a release). Its first run (e96d053)
found 4 broken links out of 146, all in LEARNING.md: a moved Starlette site
(now github.com/Kludex/starlette), an anchor I had invented on kyverno.io
and two fragments lychee cannot see; fixed in the next commit. The
Netlify-hosted docs (kind, sigstore, kyverno, …) that time out from my home
network are fine from GitHub's runners.

## Maintenance check 2026-12-24

- zlib1g CVE-2026-85091: **fixed**, exception removed (it had expired on
  2026-12-10, two weeks before this check). The rebuilt `python:3.12-slim`
  (`sha256:df5f432e...`) also fixes HIGH findings in zstd, openssl, glibc and
  passwd. No HIGH/CRITICAL finding with an available fix is left.
- Dependabot opened no PR for the rebuilt `3.12-slim` digest; it proposed
  3.13 instead (#19). Check the digest by hand:
  `docker buildx imagetools inspect python:3.12-slim`.
- Applied: codeql-action 4.39.7 (#20), uvicorn 0.55.0 (#18),
  cosign-installer 4.1.4 (#17), ruff 0.17.6 (#15).

## Other open items

- `starlette.testclient` with `httpx` is deprecated (use `httpx2`); tests
  still pass.
- Python 3.13 base image (#19, which Dependabot closed by itself after the
  digest bump) and 3.15 (closed #13): a
  minor-version upgrade, not maintenance; decide separately.
- Maintenance check 2026-11-22: CI and Docs links green on `main`; no open
  Dependabot PRs; 0 open code-scanning alerts. Dependabot *alerts*
  (repo Settings → Code security) are disabled; only version updates run.

## Optional future extensions

| Idea | Why it is interesting |
|---|---|
| **GitHub Action / CLI** (`secscan https://…`, fail CI below grade B) | turns the scanner into a reusable shift-left gate for other repos |
| **TLS checks** (protocol versions, certificate expiry, weak ciphers) | headers are only half of transport security |
| **Cookie flags** (`Secure`, `HttpOnly`, `SameSite`, `__Host-` prefix) | common real-world finding, fits the grading model |
| **e2e test in CI on kind** (Calico + Kyverno, run `k8s-verify.sh`) | proves the K8s hardening on every push, not just on my laptop |
| **Prometheus alerts** (spike in 429 / SSRF blocks, error rate, p95) | moves abuse protection from prevention to detection and response |
| **k6 load test** | measure where the concurrency cap and limits kick in; capacity numbers for the README |
| Redis-backed rate limit | one shared limit across replicas |
| GitOps (Argo CD / Flux) + SLSA provenance, Kyverno checks the SBOM attestation | closes the "manual pin" and "signature only" gaps from the threat model |
| IPv6 egress rules | needed on a dual-stack cluster |
