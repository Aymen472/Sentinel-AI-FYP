import json
from pathlib import Path
from datetime import date


ROOT = Path(".")
REPORTS = ROOT / "reports"
OUTPUT = REPORTS / "MODULE_2_FINAL_REPORT.md"


def load_json(filename):
    path = REPORTS / filename
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


baseline = load_json("baseline_results.json")
grouped = load_json("grouped_common_results.json")
dnn = load_json("dnn_grouped_results.json")
unsw = load_json("unsw_results.json")
unsw_binary = load_json("unsw_binary_results.json")

lines = []

lines.append("# Sentinel AI Module 2 Final Report")
lines.append("")
lines.append(f"Report date: {date.today()}")
lines.append("")
lines.append("## Objective")
lines.append("")
lines.append(
    "Module 2 prepared network intrusion datasets, trained machine-learning "
    "models, evaluated them with multiple metrics, and saved the trained "
    "artifacts for later integration."
)
lines.append("")

lines.append("## Datasets")
lines.append("")
lines.append("- CICIDS2017 cleaned dataset: 2,827,876 records")
lines.append("- CICIDS2017 development dataset: 119,603 records")
lines.append("- UNSW-NB15 official training and testing files")
lines.append("- CICIDS2017 and UNSW-NB15 were evaluated separately")
lines.append("")

lines.append("## Data quality audit")
lines.append("")
lines.append("- Missing values: 0")
lines.append("- Invalid numeric values: 0")
lines.append("- Infinite values: 0")
lines.append("- Exact duplicate rows: 199")
lines.append("- Repeated feature vectors: 16,918")
lines.append("- Conflicting labels for identical feature vectors: 0")
lines.append(
    "- The original combined CSV was preserved and was never overwritten"
)
lines.append("")

lines.append("## CICIDS2017 model comparison")
lines.append("")
lines.append("| Model | Accuracy | Balanced accuracy | Macro F1 |")
lines.append("|---|---:|---:|---:|")

if grouped.get("results"):
    for name, result in grouped["results"].items():
        lines.append(
            f"| {name} | "
            f"{result['accuracy']:.4f} | "
            f"{result['balanced_accuracy']:.4f} | "
            f"{result['macro_f1']:.4f} |"
        )

if dnn:
    lines.append(
        f"| grouped_dnn | "
        f"{dnn['accuracy']:.4f} | "
        f"{dnn['balanced_accuracy']:.4f} | "
        f"{dnn['macro_f1']:.4f} |"
    )

lines.append("")
lines.append(
    "Recommended CICIDS2017 model: Random Forest, because it achieved the "
    "highest grouped macro F1 and balanced accuracy."
)
lines.append("")

lines.append("## UNSW-NB15 multiclass comparison")
lines.append("")
lines.append("| Model | Accuracy | Balanced accuracy | Macro F1 |")
lines.append("|---|---:|---:|---:|")

for name, result in unsw.items():
    lines.append(
        f"| {name} | "
        f"{result['accuracy']:.4f} | "
        f"{result['balanced_accuracy']:.4f} | "
        f"{result['macro_f1']:.4f} |"
    )

lines.append("")
lines.append(
    "Recommended UNSW-NB15 multiclass model: XGBoost, based on the highest "
    "multiclass macro F1."
)
lines.append("")

lines.append("## UNSW-NB15 binary comparison")
lines.append("")
lines.append("| Model | Accuracy | Balanced accuracy | Macro F1 |")
lines.append("|---|---:|---:|---:|")

for name, result in unsw_binary.items():
    lines.append(
        f"| {name} | "
        f"{result['accuracy']:.4f} | "
        f"{result['balanced_accuracy']:.4f} | "
        f"{result['macro_f1']:.4f} |"
    )

lines.append("")
lines.append(
    "Recommended UNSW-NB15 binary detector: DNN, because it achieved the "
    "highest binary macro F1 and balanced accuracy."
)
lines.append("")

lines.append("## Saved model artifacts")
lines.append("")
lines.append("### CICIDS2017")
lines.append("")
lines.append("- `models/random_forest_cicids_dev.pkl`")
lines.append("- `models/xgboost_cicids_dev.pkl`")
lines.append("- `models/dnn_cicids_grouped.keras`")
lines.append("- `models/scaler_dnn_cicids.pkl`")
lines.append("- `models/label_encoder_dnn_cicids.pkl`")
lines.append("- `models/feature_columns_dnn_cicids.pkl`")
lines.append("")

lines.append("### UNSW-NB15")
lines.append("")
lines.append("- `models/random_forest_unsw.pkl`")
lines.append("- `models/xgboost_unsw.pkl`")
lines.append("- `models/dnn_model_unsw_fresh.keras`")
lines.append("- `models/random_forest_unsw_binary.pkl`")
lines.append("- `models/xgboost_unsw_binary.pkl`")
lines.append("- `models/dnn_model_unsw_binary.keras`")
lines.append("- `models/preprocessor_unsw.pkl`")
lines.append("- `models/preprocessor_unsw_binary.pkl`")
lines.append("")

lines.append("## Limitations")
lines.append("")
lines.append(
    "- Rare CICIDS2017 attacks such as Heartbleed and SQL Injection have very "
    "few examples."
)
lines.append(
    "- The CICIDS development set was balanced for development; its scores "
    "should not be presented as the final real-world performance."
)
lines.append(
    "- UNSW-NB15 multiclass detection is difficult for rare attack categories."
)
lines.append(
    "- The models use network-flow features and cannot directly process raw "
    "Winlogbeat Windows events."
)
lines.append(
    "- A compatible network-flow feature collector is required for live "
    "network inference."
)
lines.append("")

lines.append("## Module 3 preparation")
lines.append("")
lines.append(
    "Module 3 will load the selected model and preprocessing artifacts, "
    "accept compatible network-flow records, produce predictions, assign "
    "risk levels, and send alerts to Elasticsearch and Kibana."
)
lines.append("")

OUTPUT.write_text("\n".join(lines), encoding="utf-8")

print("Module 2 report created:")
print(OUTPUT.resolve())