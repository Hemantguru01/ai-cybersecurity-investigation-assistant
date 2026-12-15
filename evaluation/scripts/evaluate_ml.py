"""Train the deployed Isolation Forest and evaluate it (plus baselines) on the
labelled synthetic dataset. Writes evaluation/results/ml_evaluation.json/.md and
saves the model to models/isolation_forest/.

Usage: python -m evaluation.scripts.evaluate_ml
"""

from __future__ import annotations

import json
import platform
import time

from app.core.config import PROJECT_ROOT, get_settings
from app.ml.training import evaluate_and_train

DATASET = PROJECT_ROOT / "data" / "synthetic" / "synthetic_auth_full.csv"
OUT = PROJECT_ROOT / "evaluation" / "results"


def to_markdown(r: dict) -> str:
    lines = ["# ML evaluation (synthetic data)", "",
             "> All metrics below were computed on **synthetic** data produced by "
             "`scripts/generate_synthetic_data.py`. They are not evidence of real-world performance.", "",
             f"- Dataset: `{r['dataset']['file']}` (sha256 `{r['dataset']['sha256'][:16]}…`), "
             f"{r['dataset']['events']} events, {r['dataset']['windows']} account-hour windows, "
             f"{r['dataset']['positive_windows']} positive windows",
             f"- Split (chronological): train {r['split']['train']}, validation {r['split']['validation']}, "
             f"test {r['split']['test']}",
             f"- Generated: {r['generated_at']} on {r['environment']['platform']}, "
             f"Python {r['environment']['python']}, runtime {r['runtime_seconds']} s", "",
             "## Test-split results", "",
             "| Detector | Precision | Recall | F1 | FPR | TP | FP | FN | TN |",
             "|---|---|---|---|---|---|---|---|---|"]

    def row(name, m):
        c = m["confusion_matrix"]
        return (f"| {name} | {m['precision']} | {m['recall']} | {m['f1']} | {m['false_positive_rate']} | "
                f"{c['tp']} | {c['fp']} | {c['fn']} | {c['tn']} |")

    lines.append(row("Isolation Forest (val-tuned threshold)", r["isolation_forest"]["test"]))
    lines.append(row("Isolation Forest, normal priority only", r["isolation_forest"]["test_normal_priority_only"]))
    lines.append(row("Isolation Forest (train p99 threshold)", r["isolation_forest"]["test_at_train_p99_threshold"]))
    lines.append(row("Rule baseline (AUTH-* alerts)", r["rule_baseline"]["test"]))
    lines.append(row("Rules OR Isolation Forest", r["rules_or_isolation_forest"]["test"]))
    for k, v in r["supervised_comparison"].items():
        lines.append(row(f"{k} (supervised)", v["test"]))
    lines += ["", f"Isolation Forest test ROC-AUC {r['isolation_forest']['test_roc_auc']}, "
                  f"average precision {r['isolation_forest']['test_average_precision']}.", "",
              "## Per-scenario detection on the test split (windows flagged / windows)", "",
              "| Scenario | Isolation Forest | Rules | Random forest |", "|---|---|---|---|"]
    names = sorted(set(r["isolation_forest"]["test_per_scenario_detection"]) |
                   set(r["rule_baseline"]["test_per_scenario_detection"]))
    for n in names:
        def cell(d):
            v = d.get(n)
            return f"{v['flagged']}/{v['windows']}" if v else "-"
        lines.append(f"| {n} | {cell(r['isolation_forest']['test_per_scenario_detection'])} | "
                     f"{cell(r['rule_baseline']['test_per_scenario_detection'])} | "
                     f"{cell(r['supervised_comparison']['random_forest']['test_per_scenario_detection'])} |")
    lines += ["", "Rows marked `(negative)` count benign windows that were flagged (false positives).", "",
              "## Limitations", ""] + [f"- {x}" for x in r["limitations"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    settings = get_settings()
    t = time.time()
    results = evaluate_and_train(DATASET, settings, model_dir=settings.models_dir / "isolation_forest")
    results["runtime_seconds"] = round(time.time() - t, 2)
    results["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    results["environment"] = {"platform": platform.platform(), "python": platform.python_version(),
                              "processor": platform.processor()}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "ml_evaluation.json").write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    (OUT / "ml_evaluation.md").write_text(to_markdown(results), encoding="utf-8")
    print(to_markdown(results))


if __name__ == "__main__":
    main()
