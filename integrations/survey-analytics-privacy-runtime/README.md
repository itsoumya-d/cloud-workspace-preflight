# cloud-workspace-preflight + survey-analytics-privacy-runtime

Together, `cloud-workspace-preflight` and `survey-analytics-privacy-runtime` audit cloud AI/data workspace manifests for both infrastructure security (`audit_workspace`) and jurisdiction privacy-runtime compliance (`k_anonymity`, `log_retention_days`, `minor_age_years`, plus optional `watch/latest.json` freshness) over `survey-analytics-privacy-runtime`'s public `data/packs/<country>/rules.json` files (`7/12` infra-only -> `12/12` combined across the 12-case fixture).

Run: `python3 integrations/survey-analytics-privacy-runtime/run_example.py --eval` (`python3 -m pytest -v tests/test_survey_privacy_runtime_integration.py`).
