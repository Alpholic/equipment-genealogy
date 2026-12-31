"""Write the verifier's results to one HTML file that opens in any browser.

    python src/dashboard.py demo --open

The page is a snapshot. It holds its own data, needs no server or network, and shows
what ``verify.py`` found when it was written. It runs no checks itself, so anyone who
receives the file is trusting whoever made it. To check a log, run the verifier.

Only serialised parts are shown. For a lot, use ``verify.py --part``.
"""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crypto_log import format_utc
from life_model import DEFAULT_PARAMETERS, PartHistory, PartStatus, estimate_remaining_life
from verify import Analysis, StoredEvent, analyse, differing_columns, open_log

TEMPLATE = Path(__file__).with_name("dashboard.html")
PLACEHOLDER = "__DASHBOARD_DATA__"


def collect(analysis: Analysis) -> dict[str, Any]:
    """Reduce an analysis to the plain values the page shows."""
    report, histories = analysis.report, analysis.histories
    by_seq = {item.ingest_seq: _event(item, analysis) for item in analysis.stored}
    events: dict[str, list[dict[str, Any]]] = {part_id: [] for part_id in histories}
    for event in by_seq.values():
        if event["part"] in events:
            events[event["part"]].append(event)

    verdicts: dict[int, list[str]] = {}
    for seq, verdict in report.findings:
        verdicts.setdefault(seq, []).append(str(verdict))
    for item in analysis.stored:
        if differing_columns(item):
            verdicts.setdefault(item.ingest_seq, []).append("COLUMNS_DIFFER")
    expected = set(range(1, max(by_seq, default=0) + 1))
    for batch in report.batches:
        first = batch.record.commitment.first_ingest_seq
        expected.update(range(first, first + batch.record.commitment.leaf_count))
    times = [entry.occurred_at for entry in analysis.timeline.effective]
    positions = {
        stint.position: None  # a dict keeps the order in which positions first appear
        for history in histories.values()
        for stint in history.stints
        if stint.position is not None
    }
    return {
        "created_at": format_utc(datetime.now(timezone.utc)),
        "intact": report.is_intact,
        "counts": {
            "events": len(analysis.stored),
            "proven": len(report.proven),
            "unanchored": len(report.unanchored),
            "failed": len(verdicts),
            "missing": len(expected - by_seq.keys()),
        },
        "findings": [{**by_seq[seq], "verdicts": verdicts[seq]} for seq in sorted(verdicts)],
        "failures": report.failures,
        "warnings": analysis.warnings,
        "period": [format_utc(min(times)), format_utc(max(times))] if times else None,
        "positions": list(positions),
        "machines": sorted(
            {stint.machine_id for history in histories.values() for stint in history.stints}
        ),
        "life_percent": [
            DEFAULT_PARAMETERS.low_life_percent,
            DEFAULT_PARAMETERS.high_life_percent,
        ],
        "parts": [
            _part(history, analysis, events[part_id]) for part_id, history in histories.items()
        ],
        "initial_part": analysis.part_worth_showing(),
    }


def _event(item: StoredEvent, analysis: Analysis) -> dict[str, Any]:
    """Describe one event from its signed text, or from the columns if that is unreadable."""
    body = item.fields()
    payload = body["payload"]
    report = analysis.report
    if item.ingest_seq in report.faulty:
        state = "failed"
    elif item.ingest_seq in report.proven:
        state = "proven"
    else:
        state = "waiting" if item.ingest_seq in report.unanchored else "unproven"
    detail = next(
        (payload[name] for name in ("result", "work", "work_order", "reason") if name in payload),
        None,
    )
    return {
        "seq": item.ingest_seq,
        "type": body["event_type"],
        "part": body["part_id"],
        "machine": body["machine_id"],
        "at": body["occurred_at"],
        "meter": payload.get("meter_hours"),
        "detail": None if detail is None else str(detail),
        "state": state,
        "confirmed": body["event_id"] in analysis.timeline.confirmed,
    }


def _part(
    history: PartHistory, analysis: Analysis, events: list[dict[str, Any]]
) -> dict[str, Any]:
    """Describe one part: where it has been, how old it is, and what is left."""
    part, stint = history.part, history.current_stint
    life = None
    if part.design_life_hours is not None and history.status is not PartStatus.RETIRED:
        estimate = estimate_remaining_life(history, analysis.timeline)
        life = {
            "low": estimate.remaining_low_hours,
            "nominal": estimate.remaining_nominal_hours,
            "high": estimate.remaining_high_hours,
            "model": estimate.model_version,
            "dataset": estimate.dataset_hash,
        }
    return {
        "id": part.part_id,
        "type": part.component_type,
        "status": str(history.status),
        "machine": stint.machine_id if stint else None,
        "position": stint.position if stint else None,
        "hours": history.cumulative_hours,
        "measured": history.measured_hours,
        "age": history.effective_age_hours,
        "cautious_age": history.cautious_age_hours,
        "rebuilds": history.rebuild_count,
        "confirmed_rebuilds": history.confirmed_rebuild_count,
        "design_life": part.design_life_hours,
        "life": life,
        "stints": [
            {
                "machine": past.machine_id,
                "position": past.position,
                "from": format_utc(past.installed_at),
                "to": format_utc(past.removed_at) if past.removed_at else None,
                "hours": past.hours,
                "measured": past.measured_hours,
            }
            for past in history.stints
        ],
        "events": sorted(events, key=lambda event: event["at"]),
    }


def render(data: dict[str, Any]) -> str:
    """Put the data into the page template.

    Log contents are untrusted. Escaping ``<``, ``>`` and ``&`` keeps a payload such as
    ``</script>`` from ending the data block, and the page only ever inserts text.
    """
    text = json.dumps(data, separators=(",", ":"))
    for character in "<>&":
        text = text.replace(character, f"\\u{ord(character):04x}")
    return TEMPLATE.read_text(encoding="utf-8").replace(PLACEHOLDER, text)


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: 0 if the page was written, 2 if there is no log."""
    parser = argparse.ArgumentParser(description="Write the verifier's results to a web page.")
    parser.add_argument("folder", type=Path, nargs="?", default=Path("demo"))
    parser.add_argument("--open", action="store_true", help="open the page in a browser")
    args = parser.parse_args(argv)
    try:
        db, ledger = open_log(args.folder)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        data = collect(analyse(db, ledger))
    finally:
        db.close()

    page = (args.folder / "dashboard.html").resolve()
    page.write_text(render(data), encoding="utf-8", newline="\n")
    print(f"Wrote {page}")
    if args.open:
        webbrowser.open(page.as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
