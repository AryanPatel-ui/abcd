"""Inspect bot-server events stored in SQLite without starting the server."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import sqlite3
import statistics
import sys
import time

from app.mouse_features import FEATURE_NAMES as TRAJECTORY_FEATURE_NAMES


FEATURE_NAMES = (
    "request_count", "request_duration_s", "unique_paths", "get_fraction",
    "error_fraction", "static_fraction", "mean_response_bytes", "median_request_gap_s",
    "mouse_points", "mouse_duration_s", "left_clicks", "right_clicks", "middle_clicks",
    "mouse_distance_px", "median_step_px", "mean_step_px", "stationary_fraction",
    "median_mouse_gap_ms",
) + TRAJECTORY_FEATURE_NAMES
IST = timezone(timedelta(hours=5, minutes=30), "IST")


def stats(values):
    values = list(values)
    if not values:
        return {"min": None, "median": None, "mean": None, "max": None}
    return {"min": min(values), "median": statistics.median(values),
            "mean": statistics.mean(values), "max": max(values)}


def load_events(path, since_minutes=None, now=None):
    """Read stored event records without creating or changing the database."""
    path = Path(path)
    cutoff = (time.time() if now is None else now) - since_minutes * 60 if since_minutes is not None else None
    events, bad_lines = [], 0
    if not path.is_file():
        return events, bad_lines
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as connection:
        try:
            rows = connection.execute(
                "SELECT record FROM events WHERE ts >= ? ORDER BY ts, id" if cutoff is not None
                else "SELECT record FROM events ORDER BY ts, id",
                (cutoff,) if cutoff is not None else (),
            )
            for (raw,) in rows:
                try:
                    item = json.loads(raw)
                    if not isinstance(item, dict) or not isinstance(item.get("ts"), (int, float)) or not item.get("event"):
                        raise ValueError("invalid event")
                    if not math.isfinite(item["ts"]):
                        raise ValueError("invalid timestamp")
                except (ValueError, TypeError):
                    bad_lines += 1
                    continue
                events.append(item)
        except sqlite3.OperationalError as exc:
            if "no such table: events" not in str(exc):
                raise
    return sorted(events, key=lambda item: item["ts"]), bad_lines


def window_details(requests, events, start, end, seconds, threshold, kind):
    in_window = [item for item in requests if start <= item["ts"] < end]
    scored = [item for item in events if item["event"] == "session.scored" and start <= item["ts"] < end]
    gated = sum(item.get("decision") in ("challenge", "block") for item in scored)
    count = len(in_window)
    return {"kind": kind, "start_ts": start, "end_ts": end, "requests": count,
            "start_time_ist": datetime.fromtimestamp(start, IST).isoformat(),
            "end_time_ist": datetime.fromtimestamp(end, IST).isoformat(),
            "requests_per_second": count / seconds,
            "http_4xx": sum(400 <= item.get("status_code", 0) < 500 for item in in_window),
            "scored_attempts": len(scored),
            "gated_percent": 100 * gated / len(scored) if scored else 0.0,
            "threshold_exceeded": count >= threshold}


def traffic_spikes(events, seconds=60, threshold=20):
    requests = [item for item in events if item["event"] == "http.request"]
    if not requests:
        return {"sliding_peak": None, "fixed_peak": None}
    requests.sort(key=lambda item: item["ts"])
    left, best_left, best_right = 0, 0, 0
    for right, item in enumerate(requests):
        while requests[left]["ts"] <= item["ts"] - seconds:
            left += 1
        if right - left > best_right - best_left:
            best_left, best_right = left, right
    sliding_end = requests[best_right]["ts"] + 0.000001
    sliding_start = sliding_end - seconds
    fixed_counts = Counter(math.floor(item["ts"] / seconds) for item in requests)
    fixed_bucket = max(fixed_counts, key=lambda bucket: (fixed_counts[bucket], -bucket))
    fixed_start = fixed_bucket * seconds
    return {
        "sliding_peak": window_details(requests, events, sliding_start, sliding_end,
                                       seconds, threshold, "sliding"),
        "fixed_peak": window_details(requests, events, fixed_start, fixed_start + seconds,
                                     seconds, threshold, "fixed"),
    }


def visit_history(events):
    visits = {}
    for item in events:
        ref = item.get("visit_id")
        if not ref:
            continue
        visit = visits.setdefault(ref, {"visit_id_prefix": ref[:12], "start_ts": item["ts"],
                                       "last_ts": item["ts"],
                                       "score": None, "decision": None, "reason": None,
                                       "verification_status": "none", "http_requests": 0,
                                       "last_path": None, "last_status": None,
                                       "security_reason": None})
        visit["last_ts"] = max(visit["last_ts"], item["ts"])
        if item["event"] == "session.started":
            visit["start_ts"] = item["ts"]
        elif item["event"] == "http.request":
            visit["http_requests"] += 1
            visit["last_path"] = item.get("path")
            visit["last_status"] = item.get("status_code")
        elif item["event"] == "session.scored":
            if item.get("score") is not None:
                visit["score"] = item["score"]
            visit.update(decision=item.get("decision"), reason=item.get("reason"))
        elif item["event"] == "security.rejected":
            visit["security_reason"] = item.get("reason")
        elif item["event"] == "session.verify_passed":
            visit["verification_status"] = "passed"
        elif item["event"] == "session.verify_failed":
            visit["verification_status"] = "failed"
        elif item["event"] == "session.verify_rejected":
            visit["verification_status"] = "rejected"
    ordered = sorted(visits.values(), key=lambda visit: (visit["last_ts"], visit["start_ts"]),
                     reverse=True)
    for visit in ordered:
        visit["start_time"] = datetime.fromtimestamp(visit["start_ts"], IST).isoformat()
        visit["last_activity_time"] = datetime.fromtimestamp(visit["last_ts"], IST).isoformat()
        if visit["decision"] in ("allow", "observe"):
            visit["access"] = "Allowed"
        elif visit["decision"] in ("challenge", "block") or visit["security_reason"]:
            visit["access"] = "Rejected"
        else:
            visit["access"] = "Not tested"
    return ordered


def table(headers, rows):
    """Build a dependency-free terminal table with aligned columns."""
    cells = [[str(value) for value in row] for row in rows]
    widths = [max(len(header), *(len(row[index]) for row in cells))
              for index, header in enumerate(headers)]
    line = "+-" + "-+-".join("-" * width for width in widths) + "-+"
    def row(values):
        return "| " + " | ".join(str(value).ljust(width) for value, width in zip(values, widths)) + " |"
    return "\n".join([line, row(headers), line, *(row(values) for values in cells), line])


def visit_table(visits):
    if not visits:
        return "No visits found."
    labels = {"allow": "Allowed", "challenge": "Challenged", "block": "Blocked",
              "observe": "Observed"}
    rows = []
    for visit in visits:
        last_activity = datetime.fromtimestamp(visit["last_ts"], IST).strftime("%Y-%m-%d %H:%M:%S")
        score = f"{visit['score'] * 100:.1f}%" if visit["score"] is not None else "—"
        fallback = ("Rate limited" if visit.get("security_reason") in ("rate_limit", "page_rate_limit")
                    else "Rejected" if visit.get("security_reason") else "—")
        rows.append((last_activity, visit["visit_id_prefix"], visit["http_requests"],
                     score, visit["access"], labels.get(visit["decision"], fallback),
                     visit["reason"] or visit.get("security_reason") or "—",
                     visit["verification_status"], visit["last_path"] or "—",
                     visit["last_status"] if visit["last_status"] is not None else "—"))
    return table(("Latest time (IST)", "Visit ID", "Requests", "Bot score", "Access", "Verdict",
                  "Reason", "Verified", "Last path", "Status"), rows)


def text_report(result):
    if "last_visits" in result:
        return visit_table(result["last_visits"])
    if "latest_visit" in result:
        visit = result["latest_visit"]
        if not visit:
            return "No visits found."
        event_rows = [(datetime.fromtimestamp(item["ts"], IST).strftime("%H:%M:%S.%f")[:-3],
                       item["event"], item.get("method") or "—", item.get("path") or "—",
                       item.get("status_code") if item.get("status_code") is not None else "—",
                       f"{item['score'] * 100:.1f}%" if isinstance(item.get("score"), (int, float)) else "—",
                       item.get("reason") or "—") for item in visit["events"]]
        return (visit_table([visit]) + "\n\nSession events:\n" +
                table(("Time (IST)", "Event", "Method", "Path", "Status", "Bot score", "Reason"), event_rows))
    http, scoring, verification = result["http"], result["scoring"], result["verification"]
    lines = [f"HTTP: {http['total_requests']} requests; status codes {http['status_codes']}",
             f"Latency (ms): {http['latency_ms']}",
             f"Pipeline events: {result['pipeline_counts']}",
             f"Security reasons: {result['security_reasons']}",
             f"Scoring: {scoring}", f"Verification: {verification}",
             "Feature distributions by decision:"]
    for group, features in result["features_by_decision"].items():
        lines.append(f"  {group}:")
        lines.extend(f"    {name}: mean={values['mean']:.3f}, median={values['median']:.3f}"
                     for name, values in features.items())
    peak_rows = []
    for kind in ("sliding_peak", "fixed_peak"):
        peak = result["traffic"][kind]
        if peak:
            peak_rows.append((peak["kind"], peak["start_time_ist"], peak["end_time_ist"],
                              peak["requests"], f"{peak['requests_per_second']:.2f}",
                              peak["http_4xx"], peak["scored_attempts"],
                              f"{peak['gated_percent']:.1f}%",
                              "Yes" if peak["threshold_exceeded"] else "No"))
    lines.append("Traffic peaks:")
    lines.append(table(("Window", "Start (IST)", "End (IST)", "Requests", "Req/s",
                        "4xx", "Scored", "Gated", "Spike"), peak_rows))
    if result["malformed_lines"]:
        lines.append(f"Malformed lines skipped: {result['malformed_lines']}")
    lines.append("\nRecent sessions (newest first):")
    lines.append(visit_table(result.get("recent_visits", [])))
    return "\n".join(lines)


def summarize(events, seconds=60, threshold=20, bad_lines=0):
    requests = [item for item in events if item["event"] == "http.request"]
    scored = [item for item in events if item["event"] == "session.scored"]
    issued = {item.get("visit_id") for item in events if item["event"] == "session.challenge_issued"}
    passed = {item.get("visit_id") for item in events if item["event"] == "session.verify_passed"}
    decision_counts = Counter(item.get("decision") for item in scored)
    groups = {"allow": defaultdict(list), "challenge_or_block": defaultdict(list)}
    for item in scored:
        target = "allow" if item.get("decision") == "allow" else (
            "challenge_or_block" if item.get("decision") in ("challenge", "block") else None)
        if target and isinstance(item.get("features"), dict):
            for name in FEATURE_NAMES:
                value = item["features"].get(name)
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    groups[target][name].append(value)
    return {
        "events": len(events), "malformed_lines": bad_lines,
        "http": {"total_requests": len(requests),
                 "status_codes": dict(sorted(Counter(str(item.get("status_code")) for item in requests).items())),
                 "latency_ms": stats(item["duration_ms"] for item in requests if isinstance(item.get("duration_ms"), (int, float)))},
        "pipeline_counts": dict(sorted(Counter(item["event"] for item in events).items())),
        "security_reasons": dict(sorted(Counter(item.get("reason") for item in events
                                               if item["event"] == "security.decision" and item.get("reason")).items())),
        "scoring": {"total_scored": len(scored),
                    "allowed": decision_counts["allow"], "challenged": decision_counts["challenge"],
                    "blocked": decision_counts["block"], "observed": decision_counts["observe"],
                    "zero_mouse_skips": sum(item.get("reason") in ("non_mouse_input", "no_mouse_telemetry")
                                            for item in scored),
                    "bot_probability": stats(item["score"] for item in scored if isinstance(item.get("score"), (int, float)))},
        "verification": {"challenges_issued": len(issued), "passed": sum(item["event"] == "session.verify_passed" for item in events),
                         "failed": sum(item["event"] == "session.verify_failed" for item in events),
                         "rejected": sum(item["event"] == "session.verify_rejected" for item in events),
                         "abandoned": len(issued - passed)},
        "features_by_decision": {group: {name: {"mean": statistics.mean(values), "median": statistics.median(values)}
                                          for name, values in measurements.items()}
                                 for group, measurements in groups.items()},
        "traffic": traffic_spikes(events, seconds, threshold),
    }


def result_for_args(args):
    events, bad_lines = load_events(args.db_path, args.since_minutes)
    visits = visit_history(events)
    return ({"latest_visit": ({**visits[0], "events": [
             {**item, "timestamp_ist": datetime.fromtimestamp(item["ts"], IST).isoformat()}
             for item in events
             if (item.get("visit_id") or "")[:12] == visits[0]["visit_id_prefix"]]}
             if visits else None)} if args.latest_visit else
            {"last_visits": [{key: value for key, value in visit.items()
                              if key not in ("start_ts", "start_time")}
                             for visit in visits[:args.last_visits]]} if args.last_visits is not None else
            {**summarize(events, args.window_seconds, args.spike_threshold, bad_lines),
             "recent_visits": visits[:10]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", type=Path, default=Path(os.environ.get(
        "BOT_DB_PATH", str(Path(__file__).resolve().parent / "data" / "bot_state.sqlite3"))))
    parser.add_argument("--since-minutes", type=float)
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--spike-threshold", type=int, default=20)
    parser.add_argument("--last-visits", nargs="?", const=20, type=int,
                        help="show recent visits (default: 20 when no count is given)")
    parser.add_argument("--latest-visit", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--watch", nargs="?", const=2.0, type=float, metavar="SECONDS",
                        help="refresh continuously (default: every 2 seconds); Ctrl+C to stop")
    args = parser.parse_args()
    if (args.since_minutes is not None and args.since_minutes < 0) or args.window_seconds < 1 or args.spike_threshold < 1 or (args.last_visits is not None and args.last_visits < 0) or (args.watch is not None and args.watch <= 0):
        parser.error("time, window, threshold, and visit counts must be nonnegative (window and threshold positive)")
    try:
        while True:
            result = result_for_args(args)
            if args.watch is not None and sys.stdout.isatty():
                print("\033[2J\033[H", end="")
            elif args.watch is not None and not args.json:
                print(f"Updated {datetime.now(IST).strftime('%Y-%m-%d %H:%M:%S IST')}")
            if args.json:
                print(json.dumps(result, sort_keys=True,
                                 **({"separators": (",", ":")} if args.watch is not None else {"indent": 2})),
                      flush=True)
            else:
                print(text_report(result), flush=True)
            if args.watch is None:
                break
            time.sleep(args.watch)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
