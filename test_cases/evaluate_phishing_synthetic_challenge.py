"""Run the local synthetic phishing challenge set through the current detector."""

import json
from collections import defaultdict
from pathlib import Path

from ml.phishing_service import PhishingDetectionService
from services.phishing_evaluation import evaluate_phishing_prediction


def main() -> None:
    challenge_path = Path(__file__).with_name("phishing_synthetic_challenge.json")
    challenge = json.loads(challenge_path.read_text(encoding="utf-8"))
    service = PhishingDetectionService()
    rows = []
    for sample in challenge["samples"]:
        prediction = service.predict(sample["content"])
        evaluation = evaluate_phishing_prediction(
            sample["label"], prediction["is_phishing"], prediction["confidence"]
        )
        rows.append(
            {
                "sample_id": sample["sample_id"],
                "scenario": sample["scenario"],
                "label": sample["label"],
                "predicted": evaluation["predicted_label"],
                "confidence": prediction["confidence"],
                "outcome": evaluation["outcome"],
            }
        )

    counts = {outcome: sum(row["outcome"] == outcome for row in rows) for outcome in (
        "true_positive", "true_negative", "false_positive", "false_negative"
    )}
    by_scenario = defaultdict(lambda: {"samples": 0, "false_positives": 0, "false_negatives": 0, "tp": 0, "tn": 0})
    for row in rows:
        bucket = by_scenario[row["scenario"]]
        bucket["samples"] += 1
        if row["outcome"] == "true_positive":
            bucket["tp"] += 1
        elif row["outcome"] == "true_negative":
            bucket["tn"] += 1
        elif row["outcome"] == "false_positive":
            bucket["false_positives"] += 1
        elif row["outcome"] == "false_negative":
            bucket["false_negatives"] += 1

    precision = counts["true_positive"] / (counts["true_positive"] + counts["false_positive"])
    recall = counts["true_positive"] / (counts["true_positive"] + counts["false_negative"])
    print(json.dumps({
        "dataset_id": challenge["dataset_id"],
        "model_loaded": service.is_model_loaded(),
        "threshold": service.get_model_info()["threshold"],
        "counts": {"samples": len(rows), "phishing": sum(row["label"] == "phishing" for row in rows), "legitimate": sum(row["label"] == "legitimate" for row in rows), **counts},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "by_scenario": by_scenario,
        "misclassifications": [row for row in rows if row["outcome"] in ("false_positive", "false_negative")],
    }, indent=2, default=dict))


if __name__ == "__main__":
    main()
