"""Train a browser-mouse bot model from AdSERP, DELBOT, and synthetic bots.

Run: .venv/bin/python train_mouse_model.py
The saved model uses the same 16 ms sampling and 50-move feature window as the
live scorer. AdSERP participants are split by person, not by individual trial.
"""

import csv
import math
from pathlib import Path
import random
import tarfile

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from app.mouse_features import FEATURE_NAMES, sample_points, trajectory_features


ROOT = Path(__file__).resolve().parent
DATA_ROOT = ROOT / "dataformodel"
OUTPUT = ROOT / "random_forest_mouse.joblib"
THRESHOLD = 0.65


def values(points):
    row = trajectory_features(sample_points(points))
    return [row[name] for name in FEATURE_NAMES] if row else None


def load_delbot():
    rows = []
    with tarfile.open(DATA_ROOT / "dataset.tar.gz", "r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith(".txt"):
                continue
            lines = archive.extractfile(member).read().decode(errors="replace").splitlines()
            if not lines or not lines[0].startswith("resolution:"):
                continue
            width, height = map(float, lines[0].split(":", 1)[1].split(","))
            points = []
            for line in lines[1:]:
                fields = line.strip().split(",")
                if len(fields) != 4 or "Move" not in fields[1]:
                    continue
                try:
                    t, x, y = float(fields[0]), float(fields[2]), float(fields[3])
                except ValueError:
                    continue
                if not all(map(math.isfinite, (t, x, y))):
                    continue
                if abs(x) <= 1 and abs(y) <= 1:
                    x, y = x * width, y * height
                points.append((t, x, y))
            row = values(points)
            if row:
                rows.append((row, int("_bot_" in member.name), member.name.split("/")[0]))
    return rows


def load_adserp():
    rows = []
    for path in sorted((DATA_ROOT / "mouse-movement-data").glob("*.csv")):
        points = []
        with path.open(errors="replace", newline="") as stream:
            for event in csv.DictReader(stream):
                if event["event"] != "mousemove":
                    continue
                try:
                    points.append((float(event["timestamp"]), float(event["xpos"]),
                                   float(event["ypos"])))
                except ValueError:
                    continue
        row = values(points)
        if row:
            rows.append((row, path.name.split("-")[0]))
    return rows


def generated_bots(seed=117):
    """Add independent examples of obvious and smooth scripted movement."""
    rng = random.Random(seed)
    rows = []
    for style in ("stationary", "linear", "walk", "eased", "bezier"):
        for _ in range(250):
            count = rng.randint(35, 65)
            x, y = rng.randint(100, 350), rng.randint(100, 350)
            dx, dy = rng.uniform(2, 12), rng.uniform(-8, 8)
            points = []
            t = 0
            for index in range(count):
                if style == "linear":
                    x, y = x + dx, y + dy
                elif style == "walk":
                    x += rng.uniform(-35, 35)
                    y += rng.uniform(-35, 35)
                elif style == "eased":
                    factor = 1 + math.sin(math.pi * index / count)
                    x, y = x + dx * factor, y + dy * factor
                elif style == "bezier":
                    x += dx + math.sin(index / 5) * 2
                    y += dy + math.cos(index / 5) * 2
                points.append((t, x, y))
                t += rng.randint(16, 30)
            row = values(points)
            if row:
                rows.append((row, 1, "synthetic_" + style))
    return rows


def main():
    adserp = load_adserp()
    other = load_delbot() + generated_bots()
    if not adserp or not other:
        raise RuntimeError("Missing AdSERP or DELBOT training data")

    participants = sorted({person for _, person in adserp})
    train_people, other_people = train_test_split(participants, test_size=.3,
                                                  random_state=42)
    validation_people, test_people = train_test_split(other_people, test_size=.5,
                                                       random_state=42)
    train_humans = [row for row, person in adserp if person in train_people]
    validation_humans = [row for row, person in adserp if person in validation_people]
    test_humans = [row for row, person in adserp if person in test_people]
    train_indices, test_indices = train_test_split(
        list(range(len(other))), test_size=.25, random_state=42,
        stratify=[source for _, _, source in other])
    x_train = train_humans + [other[index][0] for index in train_indices]
    y_train = [0] * len(train_humans) + [other[index][1] for index in train_indices]

    model = RandomForestClassifier(n_estimators=300, min_samples_leaf=4,
                                   max_features="sqrt", class_weight="balanced",
                                   random_state=42, n_jobs=-1)
    model.fit(x_train, y_train)
    test_bot = [other[index][0] for index in test_indices if other[index][1] == 1]
    test_delbot_human = [other[index][0] for index in test_indices if other[index][1] == 0]
    def count_above(rows):
        return sum(score >= THRESHOLD for score in model.predict_proba(rows)[:, 1])
    print(f"Training examples: {len(x_train)}; AdSERP train/validation/test people: "
          f"{len(train_people)}/{len(validation_people)}/{len(test_people)}")
    print(f"Validation AdSERP humans challenged: {count_above(validation_humans)}/{len(validation_humans)}")
    print(f"Held-out AdSERP humans challenged: {count_above(test_humans)}/{len(test_humans)}")
    print(f"Held-out DELBOT humans challenged: {count_above(test_delbot_human)}/{len(test_delbot_human)}")
    print(f"Held-out DELBOT/synthetic bots caught: {count_above(test_bot)}/{len(test_bot)}")
    joblib.dump({"model": model, "features": FEATURE_NAMES, "threshold": THRESHOLD,
                 "bot_type": "mouse_trajectory", "training_sources": ["AdSERP", "DELBOT", "generated"]},
                OUTPUT)
    print(f"Saved: {OUTPUT}")


if __name__ == "__main__":
    main()
