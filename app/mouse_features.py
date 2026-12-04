"""Mouse trajectory features shared by training and live scoring."""

import math
import statistics


FEATURE_NAMES = (
    "trajectory_duration_s", "trajectory_distance_px", "trajectory_median_step_px",
    "trajectory_mean_step_px", "trajectory_stationary_fraction",
    "trajectory_path_efficiency", "trajectory_median_gap_ms",
    "trajectory_step_cv", "trajectory_gap_cv", "trajectory_median_turn_rad",
    "trajectory_sharp_turn_fraction", "trajectory_speed_cv",
)


def _cv(values):
    return statistics.pstdev(values) / (statistics.mean(values) + 1e-6) if values else 0.0


def sample_points(points):
    """Match the collector's 16 ms sampling when reading external data."""
    selected = []
    last = -1e30
    for point in points:
        if point[0] - last >= 16:
            selected.append(point)
            last = point[0]
    return selected


def trajectory_features(points):
    """Summarize the first 50 mouse moves; return None for fewer than 20."""
    points = points[:50]
    if len(points) < 20:
        return None
    steps = [math.hypot(b[1] - a[1], b[2] - a[2]) for a, b in zip(points, points[1:])]
    gaps = [b[0] - a[0] for a, b in zip(points, points[1:])]
    speeds = [step / gap for step, gap in zip(steps, gaps) if gap > 0]
    angles = []
    for a, b, c in zip(points, points[1:], points[2:]):
        u = (b[1] - a[1], b[2] - a[2])
        v = (c[1] - b[1], c[2] - b[2])
        length = math.hypot(*u) * math.hypot(*v)
        if length:
            cosine = max(-1, min(1, (u[0] * v[0] + u[1] * v[1]) / length))
            angles.append(math.acos(cosine))
    total = sum(steps)
    straightness = (math.hypot(points[-1][1] - points[0][1],
                               points[-1][2] - points[0][2]) / total if total else 0.0)
    values = (
        max(0.0, (points[-1][0] - points[0][0]) / 1000), total,
        statistics.median(steps), statistics.mean(steps),
        sum(step == 0 for step in steps) / len(steps), straightness,
        statistics.median(gaps), _cv(steps), _cv(gaps),
        statistics.median(angles) if angles else 0.0,
        sum(angle > 1 for angle in angles) / len(angles) if angles else 0.0,
        _cv(speeds),
    )
    return dict(zip(FEATURE_NAMES, values))
