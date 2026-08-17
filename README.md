# TrustApp AI — Mobile App Threat Screening

Screens a mobile app's **metadata and permissions** and returns a threat verdict —
**Safe / Suspicious / Malicious** — together with every signal that fired and the
evidence behind it.

The product is the detection core: catching spoofed banking apps and
permission-abuse patterns *before* a user installs them.

> **Scope of the claim.** TrustApp AI screens for known-malicious signatures,
> high-risk permission patterns, and package-name spoofing. It does **not**
> detect all malware, and it does not analyse binaries.

---

## Honesty note: the threat data is a seeded stub

The allowlist, malware-signature blocklist, and app catalogue in
[`seed_apps.py`](seed_apps.py) are **hand-written sample data, not a live threat
feed.** VirusTotal and Play Integrity are both gated behind approval and paid
tiers, so a student project cannot query them honestly.

**The methodology is the deliverable, not the feed.** Every detection rule is
written to consume a data source it does not own: swap `seed_apps.py` for a real
allowlist and blocklist and the engine is unchanged. Nothing in the detection
code hardcodes a specific app as good or bad — see the anti-hardcoding test in
`tests/test_signals.py::test_spoof_detector_is_not_hardcoded_to_any_package`.

Also stubbed: `signature` values are short placeholder strings, not real SHA-256
APK signing-certificate digests.

---

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # optional; SQLite is the default

uvicorn app.main:app --reload
# http://127.0.0.1:8000
```

The schema is created and seeded at boot, so there is no migration step. Local
runs default to SQLite; Render injects a Postgres `DATABASE_URL`.

```bash
pytest -q          # 46 tests
```

---

## API

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/health` | Liveness probe → `{"status":"ok"}` |
| `POST` | `/screen` | Screen one app → verdict + band + reasons |
| `GET`  | `/apps`   | Seeded catalogue; `?q=` substring search |
| `GET`  | `/`       | Frontend |

```bash
curl -X POST localhost:8000/screen \
  -H 'Content-Type: application/json' \
  -d '{"package": "com.hdfcc.bank"}'
```

```jsonc
{
  "app": { "name": "HDFC Bank", "package": "com.hdfcc.bank", ... },
  "score": 100,
  "raw_score": 100,
  "band": "malicious",
  "verdict": "Malicious",
  "capped": false,
  "reasons": [
    {
      "signal": "spoof",
      "code": "LOOKALIKE_PACKAGE",
      "detail": "Package 'com.hdfcc.bank' closely resembles the known app 'com.hdfc.bank' (96% similar by full string) but is not published by HDFC Bank Ltd.",
      "weight": 40,
      "evidence": {
        "impersonates": "com.hdfc.bank",
        "similarity": 0.963,
        "method": "full_string",
        "threshold": 0.85,
        "legitimate_publisher": "HDFC Bank Ltd",
        "observed_publisher": "HDFC Secure Apps"
      }
    }
  ],
  "intel_source": "seeded stub data — not a live threat feed"
}
```

Every reason carries its own `weight` and the `evidence` that produced it, so the
score is reproducible by hand. **This is a rules engine, not a model** — there is
no training set, no inference, and no unexplainable verdict.

---

## Signal table

| Code | Signal | Weight | Fires when |
|---|---|---|---|
| `MALWARE_SIGNATURE` | reputation | **100** | Signing certificate is on the malware blocklist. Decisive on its own. |
| `LOOKALIKE_PACKAGE` | spoof | 40 | Package is ≥0.85 similar to an allowlisted package, and the publisher/signature does not back the resemblance. |
| `PUBLISHER_SIGNATURE_MISMATCH` | spoof | 25 | The app it resembles has a different publisher, or a signature not trusted for that publisher. |
| `LOOKALIKE_TITLE` | spoof | 20 | Display name is ≥0.90 similar to an allowlisted app under a different package. |
| `DANGEROUS_PERMISSION_COMBO` | permissions | 30–45 | Every permission in a seeded attack-pattern combination is requested. |
| `DANGEROUS_PERMISSION` | permissions | 3–8 each | Individually sensitive permissions, summed. |
| `UNKNOWN_PUBLISHER` | publisher | 15 | Publisher is not on the known-good allowlist. |
| `UNTRUSTED_SOURCE` | publisher | 12 | Sideloaded or third-party store rather than a first-party store. |
| `UNTRUSTED_SIGNATURE` | publisher | 5 | Signing certificate is not a known-good signature. |
| `VERDICT_CAPPED` | engine | 0 | Explains a withheld Malicious verdict (see below). |

**Bands:** Safe `0–29` · Suspicious `30–59` · Malicious `60–100`.

### Permission combinations

Individual permissions score low; combinations score high. A messaging app
reading contacts is normal — an app reading SMS *and* contacts *and* holding a
network socket is an OTP-exfiltration shape. Intent shows up in the combination.

| Pattern | Permissions | Weight |
|---|---|---|
| OTP/credential theft | `READ_SMS` + `READ_CONTACTS` + `INTERNET` | 40 |
| Overlay attack | `BIND_ACCESSIBILITY_SERVICE` + `SYSTEM_ALERT_WINDOW` | 45 |
| SMS interception | `RECEIVE_SMS` + `SEND_SMS` + `INTERNET` | 35 |
| Dropper | `REQUEST_INSTALL_PACKAGES` + `QUERY_ALL_PACKAGES` | 30 |

Combos live in the `dangerous_combos` table, not in Python constants — adding a
detection rule is a row insert.

---

## How the spoof detector works

The anti-impersonation core, and the part worth reading. The rule is generic:
**no package name is hardcoded as bad.**

An app is a spoof when it is **(a)** confusingly similar to an allowlisted app
**and (b)** not backed by that app's real publisher or signature. Both halves are
required — similarity alone is ambiguous, because a vendor's own second app is
similar to its first, and that is not an attack.

**Step A — identity guard.** If the package is allowlisted *and* the publisher
matches, this is the genuine app. No spoof signal. (This is why the real
`com.hdfc.bank` and `com.whatsapp` stay clean.)

**Step B — similarity, two measures, take the max.** Each fails where the other
works:

- **Full-string** (`difflib.SequenceMatcher` over the whole package) — catches
  character edits inside an otherwise identical package.
- **Brand-token** — split on `.`, drop TLD and generic segments (`com`, `bank`,
  `app`, `wallet`…), require ≥4 characters, then compare pairwise. Catches a
  spoof that *pads an extra segment*, which drags the whole-string ratio below
  threshold. Dropping generic segments is what stops `com.evil.bank` from
  matching `com.hdfc.bank` on the word "bank" alone.

Measured over the seed set:

| Candidate | Full-string | Brand-token | Flagged @ 0.85 |
|---|---|---|---|
| `com.hdfcc.bank` vs `com.hdfc.bank` | 0.963 | 0.889 | **yes** |
| `com.whatsaap.messenger` vs `com.whatsapp` | 0.647 | 0.875 | **yes** — token only |
| `com.sbi.SBIFreedomPIus` (capital `I`) | 0.955 | — | **yes** |
| `com.battery.saverpro` | 0.562 | 0.40 | no |
| `com.telegram.messenger` | 0.409 | 0.36 | no |

Real spoofs score ≥0.87, unrelated apps ≤0.57. The 0.85 threshold sits in a wide
empty gap rather than being tuned to one example.

**Step C — display-name collision.** Independently: the title is ≥0.90 similar to
an allowlisted app's title under a different package. The spoofed HDFC app copies
the title `"HDFC Bank"` *verbatim*.

**Step D — confirm via identity.** The resemblance becomes a spoof only when the
publisher differs from the impersonated app's real publisher, or the signature is
not trusted for that publisher. Trusted signatures are **derived from the
allowlist** (`build_trusted_signatures`), not listed by hand — extending the
allowlist extends trust automatically.

Publisher comparison is deliberately **exact** (casefolded). Making it fuzzy
would let `"HDFC Secure Apps"` pass as `"HDFC Bank Ltd"` and defeat the detector.

### Why a Malicious verdict needs corroboration

Being off-allowlist, sideloaded, and unsigned describes most indie software.
Those circumstantial signals sum to 32 — close enough that any single permission
combo would tip an ordinary utility into "Malicious".

So reaching the Malicious band requires at least one **identifying** signal: a
malware signature, an impersonation finding, or a permission combination the seed
data weights ≥40 as a named attack pattern. Without one, the score is held at 59
and a `VERDICT_CAPPED` reason states plainly what was withheld and why.
`com.cleaner.masterlite` accumulates 78 raw points and is still reported as
Suspicious. A screener that cries wolf gets ignored, which is its own security
failure.

---

## Threat model (STRIDE)

Assets: the threat-intel reference data, the screening verdicts, and the audit log.

| Threat | Vector against this app | Mitigation | Status |
|---|---|---|---|
| **S**poofing | The *screened apps* impersonate real publishers — this is the threat the tool exists to detect. | Package/title similarity + publisher and signature verification. | Implemented |
| **S**poofing | A caller impersonates another user of the API. | No accounts; `/screen` is read-only over public seed data, so there is no identity to steal. Auth is deferred, not assumed. | Accepted (see Limitations) |
| **T**ampering | SQL injection through the package/name/search parameters to alter the allowlist — poisoning the allowlist would silently disable spoof detection. | All queries parameterized; length-bounded inputs. Regression tests in `test_api.py`. | Implemented |
| **T**ampering | A writable API mutating the intel tables. | No write endpoints are exposed. Seed data changes only by redeploy. | Implemented |
| **R**epudiation | A disputed verdict cannot be reconstructed. | `screening_log` records every decision with its full reason list; each reason carries its evidence and weight. | Implemented |
| **I**nformation disclosure | Stack traces or DSN leaking through error responses. | FastAPI returns structured errors; `DATABASE_URL` comes from the environment and `.env` is gitignored. | Implemented |
| **I**nformation disclosure | Credentials committed to git. | `.gitignore` excludes `.env`; only `.env.example` is committed. | Implemented |
| **D**enial of service | Unbounded scans or oversized payloads. | Search results capped at 20; request fields length-bounded via Pydantic; detection is O(apps × allowlist) with no I/O. | Partial — no rate limiting |
| **E**levation of privilege | Attacker gains write access to detection rules. | Rules are data, but reachable only through the database, which is not exposed publicly. | Partial — no DB-level RBAC |

### Attacker's-eye view of the detector

Worth stating plainly, since a screener that hides its own limits is a liability:

- **Below-threshold spoofing.** A package similar enough to fool a human but
  scoring under 0.85 evades the package check. The title check is a partial
  backstop; a real deployment should add homoglyph normalisation (Unicode
  confusables) and keyboard-adjacency distance.
- **Allowlist coverage.** Spoof detection can only protect brands *on* the
  allowlist. A five-entry allowlist protects five brands.
- **Permission underreporting.** Scoring trusts the declared permission set. An
  app that requests permissions at runtime, or via a dropped payload, is scored
  on what it declares — which is precisely why the dropper combo exists.
- **Publisher-name squatting.** A publisher string is not identity. Real
  verification is signing-certificate pinning; the `signature` field is where
  that belongs, and here it is stub data.

---

## OWASP notes

Mapped to the **OWASP Top 10 (2021)**:

- **A01 Broken Access Control** — no authenticated surface and no write
  endpoints, so there is nothing to escalate to. Deferred, not solved: see
  Limitations.
- **A02 Cryptographic Failures** — no secrets are stored or transmitted; Render
  terminates TLS, so all traffic is HTTPS. `.env` is gitignored.
- **A03 Injection** — every database read goes through `app/repository.py` using
  bound parameters (`select(App).where(App.package == package)`). No f-string or
  `%`-formatted SQL exists in the codebase; the one hand-written statement uses
  `text()` with no interpolated user input. `LIKE` wildcards are added to the
  *value*, never to the SQL text, so `%` and `_` from a user stay literal.
  Parameterization is verified by `test_sql_injection_attempts_are_treated_as_literal_values`,
  which asserts the tables survive. On the frontend, all API values reach the DOM
  via `textContent`/`createElement` — never `innerHTML` — so a hostile app name
  cannot become markup (**A03 XSS**).
- **A04 Insecure Design** — the corroboration rule above is a design-level
  control against false positives; the audit log is a design-level control for
  repudiation.
- **A05 Security Misconfiguration** — config comes from the environment with
  non-secret defaults; `.env.example` documents the shape without carrying
  values. The container runs as a non-root user.
- **A06 Vulnerable Components** — dependencies are pinned in
  `requirements.txt` and `pip-audit` runs in CI on every push.
- **A08 Software and Data Integrity Failures** — the domain problem itself:
  verifying that an app's claimed identity matches its signature and publisher.
- **A09 Logging and Monitoring Failures** — `screening_log` persists every
  verdict with its reasons; `/health` backs Render's health check.
- **A10 SSRF** — the app makes no outbound requests. Nothing to forge.

Static analysis: **Bandit** runs in CI alongside `pip-audit`.

---

## Limitations

- Threat data is a **seeded stub** (see above).
- **No authentication or rate limiting.** The API is read-only over public seed
  data, so this is a deliberate scope decision, not an oversight — but the
  service should not be treated as multi-tenant.
- Signature values are placeholders, not real certificate digests.
- Render's free Postgres instance expires after 30 days, and the free web service
  cold-starts after inactivity — the first request may take ~50s.

---

## Deploying to Render

`render.yaml` declares a free web service plus a free Postgres instance. Point
Render at the repo as a Blueprint; `DATABASE_URL` is wired from the database
automatically, and `/health` is the health check. HTTPS is automatic on
`*.onrender.com`.

The database is created and seeded at application boot, because the free tier
offers no shell and no persistent disk.

---

## Project layout

```
app/
  detection/          # the core — no database dependency, testable standalone
    scoring.py        # weights, bands, Signal dataclass
    permissions.py    # SIGNAL 1  permission risk
    publisher.py      # SIGNAL 2  allowlist / signature / source
    spoof.py          # SIGNAL 3  lookalike detection
    reputation.py     # SIGNAL 4  malware signatures
    engine.py         # runs all four, sums, bands, explains
  models.py           # SQLAlchemy ORM
  repository.py       # all DB reads, parameterized
  schemas.py          # Pydantic request/response
  seed.py             # idempotent seed loader
  main.py             # FastAPI routes
static/               # frontend: input, verdict band, reasons panel
tests/                # 46 tests
seed_apps.py          # the seeded threat data (STUB)
```

The detection core takes plain dicts and has no database import, so it can be
tested — and reasoned about — without a running Postgres.
