# Machine learning: method and results

> Every number here comes from **synthetic** data (see [DATA.md](DATA.md)) and says nothing about real-world performance.

## Method

- **Unit:** one account in one clock hour. A window is positive if any event in it is labelled malicious.
- **Features:** 14 behavioural features, defined in `app/ml/features.py`: volume, failures, new source
  addresses, timing and deviation from the account's own past. History features use earlier windows only.
- **Model:** standard scaling and an Isolation Forest (300 trees, seed 42), trained without labels.
- **Split:** chronological 60/20/20. The threshold is the one with the best F1 on validation, so labels
  are used to tune the threshold but not to fit the model.
- **Cold start:** accounts with fewer than 5 earlier active hours are never flagged.
- **Output:** a relative anomaly score, not a probability of attack.

## Results on the bundled dataset (seed 42)

Test split: 778 windows, 14 positive. Source: `evaluation/results/ml_evaluation.json`.

| Detector | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| **Isolation Forest, all flagged windows** | 0.482 | 0.929 | 0.634 | 1.83% | 13 | 14 | 1 | 750 |
| **Isolation Forest, normal priority only** | 0.765 | 0.929 | 0.839 | 0.52% | 13 | 4 | 1 | 760 |
| Isolation Forest (99th percentile of training scores) | 0.857 | 0.429 | 0.571 | 0.13% | 6 | 1 | 8 | 763 |
| Rules only | 0.750 | 0.214 | 0.333 | 0.13% | 3 | 1 | 11 | 763 |
| Logistic regression (supervised) | 0.867 | 0.929 | 0.897 | 0.26% | 13 | 2 | 1 | 762 |
| Random forest (supervised) | 1.000 | 0.714 | 0.833 | 0.00% | 10 | 0 | 4 | 764 |

ROC-AUC is 0.994 and average precision 0.783. The forest's main contribution is low-and-slow guessing:
10 of 10 windows, against 0 of 10 for the rules. The supervised models saw the same scenario types in
training, so they are an optimistic upper bound and are not deployed.

## The seed-42 recall is optimistic

Repeating the whole procedure on 20 other seeds (320 positive windows) gives **pooled precision 0.413 and
recall 0.766**. Recall varies a lot between seeds (mean 0.83, standard deviation 0.17). Use these figures
rather than 0.93 when describing the detector.

## The saved model on new data, and a simple rule that beats it

`evaluation/scripts/evaluate_deployed_model.py` scores the saved model, without retraining, on the test periods of seeds
2001 to 2020 (380 positive windows).

| | Precision | Recall | F1 |
|---|---|---|---|
| All flagged windows | 0.511 | 0.918 | 0.657 |
| Normal priority only | 0.839 | 0.918 | 0.877 |
| **Simple rule: any failure and any address new to the account** | **0.944** | **0.895** | **0.919** |

**Finding:** the simple rule does better. Every generated attacker uses an address the victim never used, so that feature
alone has a ROC-AUC of 0.958. This data cannot show that machine learning is needed. Accuracy is not reported as a
headline because never raising an alert scores 98.2%.

The same script checks for leakage: no events are shared between splits, no attack crosses a split, and features do not
change when later events or labels are removed.

## Why precision is about 0.48

10 of the 14 false positives in the test split are the same benign event: a user mistypes a password once or twice and then
logs in **from an address they already use**. Failures are rare in training, so the forest treats any
failure as unusual and has no notion that a familiar address makes it less suspicious.

## Can false positives be cut without losing recall?

`evaluation/scripts/experiment_false_positives.py` compares candidates. Error analysis used the seed-42
validation split, candidates were compared on seeds 1 to 10, and seeds 101 to 120 were run for confirmation.

**Typo gate:** do not flag a window with 1 or 2 failures if the last login attempt succeeded and every
source address had an earlier successful login for that account.

| Held-out seeds 101 to 120, pooled | Precision | Recall | FP | FN |
|---|---|---|---|---|
| All flagged windows | 0.413 | 0.766 | 348 | 75 |
| **Typo gate, same threshold** | **0.778** | **0.766** | **70** | **75** |
| Typo gate, threshold re-tuned | 0.782 | 0.806 | 72 | 62 |
| Two extra features, no gate | 0.671 | 0.747 | 117 | 81 |
| Extra features and gate | 0.824 | 0.747 | 51 | 81 |

A stress test moves the guessing attacks to the victim's own address, as if malware ran on the workstation:

| Stress test, same seeds | Precision | Recall | FP | FN |
|---|---|---|---|---|
| All flagged windows | 0.393 | 0.703 | 348 | 95 |
| Typo gate, same threshold | 0.759 | 0.691 | 70 | 99 |

**Finding:** the gate removes 80% of false positives with no loss of recall on standard data, and loses
4 of 225 detections in the stress test. Extra features alone cost recall, so they are not recommended.

## The deployed rule: low priority, not hidden

The typo gate runs as a **priority mark**. An anomalous window is marked low priority when it has 1 or 2 failures, the
last login attempt succeeded, and every event came from an address the account had already used successfully. An event
with no address never qualifies.

| A low-priority window | |
|---|---|
| Score, flag and evidence | unchanged and visible, with the reason shown |
| Position in the anomaly list | after normal-priority windows |
| ML-only incidents | still created |
| Severity of a rule-based incident | not raised by a low-priority window |

On the bundled test split, normal-priority windows alone give precision 0.765 and recall 0.929 (TP 13, FP 4, FN 1). All
flagged windows together still give 0.482. On the demo data, 23 of 62 anomalous windows become low priority, and no
incident or severity changes.

Risks that remain:

- An attacker who already works from a familiar address, or shares one through NAT or a VPN, and guesses within two
  attempts is marked low priority.
- The generator creates exactly this typo pattern, so part of the measured gain comes from the generator.
- Seeds share the same attack schedule, so they are not independent evidence about attacks.

Turn it off or change the limit under `anomaly.low_priority_mistyped_password` in `config/correlation.yaml`.

## Reproduce

```powershell
.\.venv\Scripts\python -m evaluation.scripts.evaluate_ml                  # retrains the model, seconds
.\.venv\Scripts\python -m evaluation.scripts.evaluate_deployed_model       # saved model on 20 new seeds, minutes
.\.venv\Scripts\python -m evaluation.scripts.experiment_false_positives   # 30 seeds, about 12 minutes
```

## Limitations

- Synthetic data only, few positives, and one dominant attack type in the test split.
- After an attacker logs in successfully, their address becomes "familiar". This caused the missed
  off-hours logins on the bundled data.
- The cold-start rule hides real attacks on accounts with little history. In the demo data the 22-failure attack on
  `user12` scores 0.74, above the 0.626 threshold, but is not flagged because only 4 earlier active hours exist.
  The rules catch it.
- Account-hour windows split activity that crosses an hour boundary.
- No drift monitoring. Retrain and re-tune the threshold on local data before any real use.
