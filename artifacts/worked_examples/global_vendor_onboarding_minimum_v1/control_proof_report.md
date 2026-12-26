# Control Proof — vendor_onboarding_b_global_v1

- Workflow: vendor_onboarding
- Stage: B
- Status: **PASS**

## KPI Dashboard (False-Allow First)
- Cases: 15
- Pass rate: 100.00%
- False allow: 0 (rate 0.00%)
- False deny: 0 (rate 0.00%)

## Case Matrix

| Case | Expected | Actual | Passed |
|---|---|---|---|
| GLOBAL_ALLOW_MINIMAL | allow | allow | True |
| GLOBAL_ALLOW_OPTIONALS | allow | allow | True |
| GLOBAL_ALLOW_NORMALIZED_NAME | allow | allow | True |
| GLOBAL_ALLOW_ALT_COUNTRY | allow | allow | True |
| GLOBAL_ALLOW_ALPHANUM_TAX | allow | allow | True |
| GLOBAL_DENY_MISSING_COMPANY | deny | deny | True |
| GLOBAL_DENY_MISSING_TAX_ID | deny | deny | True |
| GLOBAL_DENY_MISSING_COUNTRY | deny | deny | True |
| GLOBAL_DENY_MISSING_EMAIL | deny | deny | True |
| GLOBAL_DENY_UNKNOWN_FIELD | deny | deny | True |
| GLOBAL_DENY_BAD_EMAIL | deny | deny | True |
| GLOBAL_DENY_BAD_COUNTRY_LOWER | deny | deny | True |
| GLOBAL_DENY_BAD_COUNTRY_LONG | deny | deny | True |
| GLOBAL_DENY_BAD_COUNTRY_NUMERIC | deny | deny | True |
| GLOBAL_DENY_COMPOUND | deny | deny | True |

## Notes
- Control proof fails if any expected case fails or any false allow is observed.
- Designed for deterministic regression review.
