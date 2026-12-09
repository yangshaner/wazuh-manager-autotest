import json
import sys
from pathlib import Path


def _safe_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def main():
    results_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("report/result")
    out = ["### Test Result Summary", ""]
    try:
        results = []
        for f in results_dir.glob("*-result.json"):
            try:
                results.append(json.loads(f.read_text(encoding="utf-8")))
            except Exception:
                continue

        counts = {"passed": 0, "failed": 0, "broken": 0, "skipped": 0, "unknown": 0}
        failed_names = []
        starts, stops = [], []
        for r in results:
            st = r.get("status") or "unknown"
            counts[st] = counts.get(st, 0) + 1
            if st in ("failed", "broken"):
                failed_names.append(r.get("name") or "?")
            s = _safe_int(r.get("start"))
            p = _safe_int(r.get("stop"))
            if s is not None:
                starts.append(s)
            if p is not None:
                stops.append(p)

        total = len(results)
        out.append("| Metric | Count |")
        out.append("|---|---|")
        out.append(f"| Total | {total} |")
        for k in ("passed", "failed", "broken", "skipped"):
            out.append(f"| {k} | {counts.get(k, 0)} |")
        if starts and stops:
            out.append(f"| Duration | {(max(stops) - min(starts)) / 1000.0:.1f}s |")
        out.append("")

        if failed_names:
            out.append(f"**Failed / broken tests ({len(failed_names)}):**")
            for n in failed_names[:25]:
                out.append(f"- {n}")
            if len(failed_names) > 25:
                out.append(f"- ... {len(failed_names)} total, see Allure report for details")
        else:
            out.append("All passed (failed / broken: 0)")
        out.append("")
        out.append("> See the attached Allure report for detailed request/response, exception classification,"
                   " and environment info.")
    except Exception as e:
        out.append(f"_Summary generation failed: {e!r}_")
    print("\n".join(out))


if __name__ == "__main__":
    main()
