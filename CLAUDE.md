# TrustApp AI — Mobile App Threat Screening

## What this is
A web tool that screens a mobile app and returns a threat verdict —
Safe / Suspicious / Malicious — with the signals that fired. Core job
is threat detection: catching spoofed/malicious apps (e.g. fake
banking apps) before a user installs. PS: Vyora (291), Strong
Institutions, Code for Communities 2026.
Rubric: the IDEA itself is security-focused (threat detection).

## Input (chosen for free deploy)
Screen by app METADATA + PERMISSIONS. No file upload (Render free tier
has no persistent disk). User enters/selects an app; tool pulls its
seeded metadata and scores it. Seed ~15 apps: known-good, known-bad,
and spoofed lookalikes.

## The detection core (this is the product, not a feature)
Given an app, compute a threat verdict from explainable signals:
1. **Permission risk** — parse requested permissions, score dangerous
   COMBINATIONS (e.g. READ_SMS + READ_CONTACTS + INTERNET = OTP/
   credential-theft pattern). Individual + combo weights.
2. **Signature / publisher check** — verify publisher against a seeded
   known-good allowlist and known-malware blocklist.
3. **Spoof detection** — flag package names / app titles that mimic a
   real app but from a different publisher (e.g. "com.hdfc.bank" vs
   "com.hdfcc.bank"). This is the core anti-impersonation signal.
4. **Reputation** — match signature hash against seeded malware set.
Verdict = weighted sum -> Safe / Suspicious / Malicious. ALWAYS return
the list of reasons. Rules, explainable — NOT an ML model.

## Demo (mentor briefing: "make the hard part visible")
Open with a seeded spoofed banking app -> Malicious, with reasons
(lookalike package + dangerous perms + not on allowlist). That's the
30-second opener. Include a /screen endpoint and a results panel.

## Stack (free-deploy, non-industrial)
FastAPI + Pydantic, PostgreSQL + SQLAlchemy (parameterized queries),
plain HTML + vanilla JS. Deploy: Render (render.yaml + free Postgres),
automatic HTTPS. Add GET /health returning {"status":"ok"}.

## Copy from old repo (infra, don't rebuild)
Dockerfile + docker-compose, GitHub Actions CI (bandit + pip-audit),
render.yaml, .env.example pattern, auth (JWT/argon2) + audit logging IF
time allows — but the DETECTION CORE ships first.

## Build order (ship a gradeable cyber-core first)
1. Models + seed data (good/bad/spoofed apps, permission sets, blocklist)
2. Permission-risk scorer (combinations)
3. Signature/publisher allowlist+blocklist check
4. Spoof/lookalike detector
5. /screen endpoint -> verdict + reasons ; GET /health
6. Frontend: enter app -> verdict + reasons panel
7. render.yaml + deploy
8. pytest: assert each signal fires on its planted app
9. (if time) auth + audit log
10. README: threat model (STRIDE), signal table, OWASP notes

## Honesty constraints
- Seed the threat data; note as stub in README (VirusTotal/Play
  Integrity are gated). Methodology is the deliverable, not a live feed.
- Scope the claim: "screens for known-malicious signatures, high-risk
  permission patterns, and package-name spoofing" — NOT "detects all
  malware."

## Resume line
"Built TrustApp AI, a mobile-app threat-screening web tool that
detects malicious/spoofed apps via permission-combination analysis,
publisher signature verification, and package-name spoof detection
(FastAPI, PostgreSQL, Docker, CI with Bandit/pip-audit). Deployed on
Render with HTTPS."
