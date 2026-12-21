"""GSA Compliance Robot — reusable Robot Framework automations and
audit-evidence helpers for GSA security assessments and RPA tasks.

See the package README for usage. Submodules:
  - env                    : .env loading, secret masking
  - auth_session_launch    : CLI and browser auth session launch verification + token fingerprinting
  - redaction              : Robot listener masking secrets in output.xml/log.html
  - api_common             : HTTP header/response helpers
  - browser_session        : Playwright/Browser lifecycle keywords
  - browser_recording      : Redacted operator-action recorder for RF Browser
  - reporting              : compliance artifact/report/dashboard generation
  - allure_helpers         : Allure attachment keywords
  - bod1801                : DHS BOD 18-01 SPF/DMARC/TLS/HTTPS/HSTS posture checks
  - vulnerability_timeline : GSA vulnerability remediation SLA timeline tracking
  - node_versions          : Generic Node.js version-pin extraction and vulnerable-range policy (CVE-2026-143945)
  - javascript_assets      : Live-site JavaScript asset inventory, SRI/version-pin policy, vendor allowlist, and Dependabot coverage
  - evidence_manifest      : Evidence run provenance and SHA-256 manifest writer
  - github                 : GitHub REST/GraphQL client, read-only evidence collector + repo URL normalizer
  - poam_validation        : Read-only POA&M observation recorder, tag contract, and poam-open semantics
  - cloudgov               : unified cloud.gov API/CLI client
  - aws_usage_attribution  : Read-only AWS cost-anomaly attribution (CloudTrail callers, role chain, host/creator lookup)
  - cloudlogs              : AWS/Azure/GCP log-query client adapters
  - vendor_sync            : CLI (`gsa-robot-vendor`) for syncing/checking .resource files
"""

__version__ = "0.2.0"
