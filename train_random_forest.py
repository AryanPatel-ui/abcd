"""Train a phase 1 human-vs-bot classifier from session behavior.

Usage:
    python3 -m pip install scikit-learn
    python3 train_random_forest.py
    python3 train_random_forest.py --bot advanced
    python3 train_random_forest.py --bot moderate

Run --features-only to check extraction without scikit-learn.
"""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import math
from pathlib import Path
import json
import re
import statistics


ROOT = Path(__file__).resolve().parent / "dataformodel" / "web_bot_detection_dataset" / "phase1"
LOG_RE = re.compile(
    r'^\S+ \S+ \[([^]]+)\] "([^"]*)" (\d{3}|-) (\S+) "([^"]*)" (\S+) "([^"]*)"$'
)
POINT_RE = re.compile(r"\[(-?\d+),(-?\d+)\]")


def load_labels(bot):
    bot_types = ("moderate", "advanced") if bot == "both" else (bot,)
    result = {"train": {}, "test": {}}
    for split in ("train", "test"):
        for bot_type in bot_types:
            file = ROOT / "annotations" / f"humans_and_{bot_type}_bots" / split
            rows = [line.split() for line in file.read_text().splitlines() if line.strip()]
            if len({session for session, _ in rows}) != len(rows):
                raise ValueError(f"Duplicate session in {file}")
            for session, label in rows:
                target = "bot" if bot == "both" and label != "human" else label
                if session in result[split] and result[split][session] != target:
                    raise ValueError(f"Conflicting labels for {session}")
                result[split][session] = target
    if set(result["train"]) & set(result["test"]):
        raise ValueError("Train and test sessions overlap")
    return result


def load_log_features(session_ids):
    requests = defaultdict(list)
    for file in (ROOT / "data" / "web_logs").rglob("*.log"):
        with file.open(errors="replace") as lines:
            for line in lines:
                match = LOG_RE.match(line.rstrip("\n"))
                if not match:
                    continue
                timestamp, request, status, size, _, session, _ = match.groups()
                if session not in session_ids:
                    continue
                parts = request.split()
                method = parts[0] if parts else ""
                path = parts[1].split("?", 1)[0] if len(parts) > 1 else ""
                try:
                    t = datetime.strptime(timestamp, "%d/%b/%Y:%H:%M:%S %z").timestamp()
                except ValueError:
                    continue
                requests[session].append((t, method, path, int(status) if status.isdigit() else 0,
                                          int(size) if size.isdigit() else 0))

    output = {}
    for session in session_ids:
        rows = sorted(requests[session])
        times = [row[0] for row in rows]
        paths = [row[2] for row in rows]
        gaps = [b - a for a, b in zip(times, times[1:])]
        output[session] = {
            "request_count": len(rows),
            "request_duration_s": times[-1] - times[0] if len(times) > 1 else 0,
            "unique_paths": len(set(paths)),
            "get_fraction": sum(row[1] == "GET" for row in rows) / len(rows) if rows else 0,
            "error_fraction": sum(row[3] >= 400 for row in rows) / len(rows) if rows else 0,
            "static_fraction": sum(path.endswith((".js", ".css", ".png", ".jpg", ".ico"))
                                   for path in paths) / len(rows) if rows else 0,
            "mean_response_bytes": statistics.mean(row[4] for row in rows) if rows else 0,
            "median_request_gap_s": statistics.median(gaps) if gaps else 0,
        }
    return output


def load_mouse_features(bot, session_ids):
    folders = [ROOT / "data" / "mouse_movements" / f"humans_and_{kind}_bots"
               for kind in (("moderate", "advanced") if bot == "both" else (bot,))]
    output = {}
    for session in session_ids:
        file = next((folder / session / "mouse_movements.json" for folder in folders
                     if (folder / session / "mouse_movements.json").exists()), None)
        if file is None:
            raise FileNotFoundError(f"No mouse data for {session}")
        record = json.loads(file.read_text())
        if record["session_id"] != session:
            raise ValueError(f"Session mismatch: {file}")
        times = [int(value) for value in record["mousemove_times"].split(",") if value]
        points = [(int(x), int(y)) for x, y in POINT_RE.findall(record["mousemove_total_behaviour"])]
        if len(times) != len(points):
            raise ValueError(f"Point/time count mismatch: {file}")
        gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
        steps = [math.hypot(x2 - x1, y2 - y1)
                 for (x1, y1), (x2, y2) in zip(points, points[1:])]
        actions = record["total_behaviour"]
        output[session] = {
            "mouse_points": len(points),
            "mouse_duration_s": (times[-1] - times[0]) / 1000 if len(times) > 1 else 0,
            "left_clicks": actions.count("[c(l)]"),
            "right_clicks": actions.count("[c(r)]"),
            "middle_clicks": actions.count("[c(m)]"),
            "mouse_distance_px": sum(steps),
            "median_step_px": statistics.median(steps) if steps else 0,
            "mean_step_px": statistics.mean(steps) if steps else 0,
            "stationary_fraction": sum(step == 0 for step in steps) / len(steps) if steps else 0,
            "median_mouse_gap_ms": statistics.median(gaps) if gaps else 0,
        }
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bot", choices=("both", "moderate", "advanced"), default="both")
    parser.add_argument("--features-only", action="store_true")
    parser.add_argument("--output", type=Path, help="Saved model path (default: random_forest_<bot>.joblib)")
    args = parser.parse_args()

    labels = load_labels(args.bot)
    session_ids = set(labels["train"]) | set(labels["test"])
    logs = load_log_features(session_ids)
    mouse = load_mouse_features(args.bot, session_ids)
    features = {session: {**logs[session], **mouse[session]} for session in session_ids}
    names = sorted(next(iter(features.values())))
    print(f"Extracted {len(names)} features for {len(session_ids)} sessions")
    for split in ("train", "test"):
        print(f"{split}: {dict(Counter(labels[split].values()))}")
    if args.features_only:
        return

    try:
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import balanced_accuracy_score, classification_report, confusion_matrix
    except ImportError as exc:
        raise SystemExit("Install dependencies: python3 -m pip install scikit-learn joblib") from exc

    x_train = [[features[s][name] for name in names] for s in labels["train"]]
    y_train = list(labels["train"].values())
    x_test = [[features[s][name] for name in names] for s in labels["test"]]
    y_test = list(labels["test"].values())
    model = RandomForestClassifier(n_estimators=300, min_samples_leaf=2,
                                   class_weight="balanced", random_state=42, n_jobs=-1)
    model.fit(x_train, y_train)
    predicted = model.predict(x_test)
    print(f"Balanced accuracy: {balanced_accuracy_score(y_test, predicted):.3f}")
    print(classification_report(y_test, predicted, zero_division=0))
    print("Confusion matrix (rows=true, columns=predicted):")
    print("Labels:", list(model.classes_))
    print(confusion_matrix(y_test, predicted, labels=model.classes_))
    print("Top features:")
    for name, importance in sorted(zip(names, model.feature_importances_),
                                   key=lambda item: item[1], reverse=True)[:10]:
        print(f"  {name}: {importance:.3f}")
    output = args.output or Path(__file__).resolve().parent / f"random_forest_{args.bot}.joblib"
    joblib.dump({"model": model, "features": names, "bot_type": args.bot,
                 "training_phase": "phase1"}, output)
    print(f"Saved model: {output}")


if __name__ == "__main__":
    main()
