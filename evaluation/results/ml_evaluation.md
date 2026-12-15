# ML evaluation (synthetic data)

> All metrics below were computed on **synthetic** data produced by `scripts/generate_synthetic_data.py`. They are not evidence of real-world performance.

- Dataset: `data/synthetic/synthetic_auth_full.csv` (sha256 `a99e1d92df3a5c3e…`), 9078 events, 4159 account-hour windows, 101 positive windows
- Split (chronological): train {'windows': 2516, 'positives': 54}, validation {'windows': 865, 'positives': 33}, test {'windows': 778, 'positives': 14}
- Generated: 2026-12-15T07:15:52Z on Windows-11-10.0.26300-SP0, Python 3.12.10, runtime 13.29 s

## Test-split results

| Detector | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| Isolation Forest (val-tuned threshold) | 0.4815 | 0.9286 | 0.6341 | 0.01832 | 13 | 14 | 1 | 750 |
| Isolation Forest, normal priority only | 0.7647 | 0.9286 | 0.8387 | 0.00524 | 13 | 4 | 1 | 760 |
| Isolation Forest (train p99 threshold) | 0.8571 | 0.4286 | 0.5714 | 0.00131 | 6 | 1 | 8 | 763 |
| Rule baseline (AUTH-* alerts) | 0.75 | 0.2143 | 0.3333 | 0.00131 | 3 | 1 | 11 | 763 |
| Rules OR Isolation Forest | 0.4815 | 0.9286 | 0.6341 | 0.01832 | 13 | 14 | 1 | 750 |
| logistic_regression (supervised) | 0.8667 | 0.9286 | 0.8966 | 0.00262 | 13 | 2 | 1 | 762 |
| random_forest (supervised) | 1.0 | 0.7143 | 0.8333 | 0.0 | 10 | 0 | 4 | 764 |

Isolation Forest test ROC-AUC 0.9942, average precision 0.7828.

## Per-scenario detection on the test split (windows flagged / windows)

| Scenario | Isolation Forest | Rules | Random forest |
|---|---|---|---|
| benign_forgotten_password (negative) | 1/1 | 1/1 | 0/1 |
| brute_force_success | 1/1 | 1/1 | 0/1 |
| distributed_credential_attack | 1/1 | 1/1 | 1/1 |
| low_and_slow_bruteforce | 10/10 | 0/10 | 9/10 |
| off_hours_new_ip_login | 1/2 | 1/2 | 0/2 |

Rows marked `(negative)` count benign windows that were flagged (false positives).

## Limitations

- All data is synthetic; metrics describe performance on the generator's scenarios only and say nothing about real-world attacks.
- Supervised models learn the generator's patterns and are expected to look optimistic.
- Windows are labelled malicious if any contained event is labelled malicious.
- The test split covers only the last ~20% of the time range and contains few positive windows, so metrics have high variance.
