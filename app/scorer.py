"""Machine-learning scorer and feature builder for a visitor session."""

import math
import statistics

import joblib

from . import config
from .mouse_features import trajectory_features


class BotScorer:
    """Load the saved Random Forest model once and score one visit."""

    def __init__(self, model_path=config.MODEL_PATH, challenge_threshold=None,
                 legacy_model_path=config.LEGACY_MODEL_PATH):
        # New trajectory model catches short scripts. The original model still
        # helps on long sessions similar to its training data.
        saved = joblib.load(model_path)  # Load only a model file you trust.
        self.model = saved["model"]
        self.feature_names = tuple(saved["features"])
        self.challenge_threshold = (saved.get("threshold", 0.70) if challenge_threshold is None
                                    else challenge_threshold)
        classes = list(self.model.classes_)
        self.bot_column = classes.index("bot" if "bot" in classes else 1)
        legacy = joblib.load(legacy_model_path)
        self.legacy_model = legacy["model"]
        self.legacy_feature_names = tuple(legacy["features"])
        self.legacy_bot_column = list(self.legacy_model.classes_).index("bot")
        self.legacy_threshold = 0.70

    def assess(self, features: dict[str, float]) -> dict[str, str | float]:
        """Validate the model inputs and return a bot score plus decision."""
        missing = (set(self.feature_names) | set(self.legacy_feature_names)) - set(features)
        if missing:
            raise ValueError(f"Missing features: {', '.join(sorted(missing))}")

        # Arrange numbers in the exact order the model learned during training.
        values = {}
        for name in set(self.feature_names) | set(self.legacy_feature_names):
            value = features[name]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"{name} must be a number")
            value = float(value)
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be a finite nonnegative number")
            if name.endswith("_fraction") and value > 1:
                raise ValueError(f"{name} must be between 0 and 1")
            values[name] = value

        mouse_score = float(self.model.predict_proba(
            [[values[name] for name in self.feature_names]])[0][self.bot_column])
        legacy_score = float(self.legacy_model.predict_proba(
            [[values[name] for name in self.legacy_feature_names]])[0][self.legacy_bot_column])
        # The old model had no human examples with fewer than ~5,400 mouse
        # points. Its high scores on shorter real visits are not dependable.
        legacy_eligible = values["mouse_points"] >= 5000
        mouse_gate = mouse_score >= self.challenge_threshold
        legacy_gate = legacy_eligible and legacy_score >= self.legacy_threshold
        model_used = ("mouse" if mouse_gate or not legacy_eligible or mouse_score >= legacy_score
                      else "legacy")
        score = mouse_score if model_used == "mouse" else legacy_score
        return {
            "decision": "challenge" if mouse_gate or legacy_gate else "allow",
            "bot_probability": score,
            "mouse_score": mouse_score,
            "legacy_score": legacy_score,
            "model_used": model_used,
        }


# Single shared scorer loaded once at startup so requests don't reload the file each time.
guard = BotScorer()


def feature_row(visit) -> dict[str, float]:
    """Turn a visit's requests and mouse trail into logged and model inputs."""
    # --- Part A: 8 numbers from web-server request records ---
    requests = sorted(visit.requests)
    times = [item[0] for item in requests]
    paths = [item[2] for item in requests]
    gaps = [b - a for a, b in zip(times, times[1:])]
    count = len(requests)

    # --- Part B: 10 numbers from browser mouse and click records ---
    moves = visit.moves
    mouse_times = [item[0] for item in moves]
    mouse_gaps = [b - a for a, b in zip(mouse_times, mouse_times[1:]) if b > a]
    steps = [math.hypot(b[1] - a[1], b[2] - a[2]) for a, b in zip(moves, moves[1:])]

    row = {
        "request_count": count,
        "request_duration_s": times[-1] - times[0] if count > 1 else 0,
        "unique_paths": len(set(paths)),
        "get_fraction": sum(item[1] == "GET" for item in requests) / count if count else 0,
        "error_fraction": sum(item[3] >= 400 for item in requests) / count if count else 0,
        "static_fraction": sum(path.endswith((".js", ".css", ".png", ".jpg", ".ico"))
                               for path in paths) / count if count else 0,
        "mean_response_bytes": statistics.mean(item[4] for item in requests) if count else 0,
        "median_request_gap_s": statistics.median(gaps) if gaps else 0,
        "mouse_points": len(moves),
        "mouse_duration_s": (mouse_times[-1] - mouse_times[0]) / 1000 if len(moves) > 1 else 0,
        "left_clicks": visit.clicks["left"],
        "right_clicks": visit.clicks["right"],
        "middle_clicks": visit.clicks["middle"],
        "mouse_distance_px": sum(steps),
        "median_step_px": statistics.median(steps) if steps else 0,
        "mean_step_px": statistics.mean(steps) if steps else 0,
        "stationary_fraction": sum(step == 0 for step in steps) / len(steps) if steps else 0,
        "median_mouse_gap_ms": statistics.median(mouse_gaps) if mouse_gaps else 0,
    }
    row.update(trajectory_features(moves) or {})
    return row
