"""Command-line verifier: is the log intact, and what does it say about one part?

    python src/verify.py demo
    python src/verify.py demo --part HP-210-0001

The report keeps two questions apart:

* Integrity: are these the signed events, complete and unchanged since anchoring?
  Failures are marked FAIL and set exit code 1.
* Consistency: do the events contradict each other? Contradictions are marked WARN.
  They do not affect the exit code, because an intact log can still be wrong.

Neither question is "did the work really happen?". No check here can answer that.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from anchor import AnchorRecord, Commitment, LedgerAnchor, LedgerError, MockLedgerAnchor, PartIndex
from crypto_log import (
    INDEXED_FIELDS,
    EventType,
    KeyRing,
    MalformedEventError,
    SignedEvent,
    Verdict,
    audit_log,
    hash_body,
    key_id_for,
    merkle_proof,
    merkle_root,
    verify_merkle_proof,
)
from life_model import (
    Part,
    PartHistory,
    PartStatus,
    Timeline,
    build_timeline,
    estimate_remaining_life,
    replay_part,
)

DATABASE_FILE = "server.db"
LEDGER_FILE = "ledger.jsonl"
CLOCK_TOLERANCE = timedelta(minutes=5)

EXPLANATIONS = {
    Verdict.MALFORMED: "the stored text is not a valid event",
    Verdict.HASH_MISMATCH: "the text was changed after it was signed",
    Verdict.UNKNOWN_KEY: "no key on file for this device and key id",
    Verdict.BAD_SIGNATURE: "the device's key did not sign this content",
    Verdict.DUPLICATE: "the event is stored twice",
    Verdict.ID_CONFLICT: "the event id is already used for other content",
    Verdict.SEQ_GAP: "earlier events of this device are missing",
    Verdict.SEQ_REUSED: "the device already used this sequence number",
    Verdict.BROKEN_LINK: "it does not link to the device's previous event",
}
# These verdicts mean the content cannot be relied on, wherever it sits in the chain.
_CONTENT_FAULTS = {
    Verdict.MALFORMED,
    Verdict.HASH_MISMATCH,
    Verdict.UNKNOWN_KEY,
    Verdict.BAD_SIGNATURE,
}


# ------------------------------------------------------------------------- loading


@dataclass(frozen=True)
class StoredEvent:
    """One row of lifecycle_events: the signed event and its unsigned companions."""

    ingest_seq: int
    event: SignedEvent
    received_at: datetime
    columns: dict[str, Any]

    def fields(self) -> dict[str, Any]:
        """Return the signed fields, or the unsigned columns if the text is unreadable."""
        try:
            return self.event.body()
        except MalformedEventError:
            return {**self.columns, "payload": {}}


def load_events(db: sqlite3.Connection) -> list[StoredEvent]:
    """Read the whole log in ingest order."""
    rows = db.execute(
        "SELECT ingest_seq, canonical_body, event_hash, signature, received_at,"
        f" {', '.join(INDEXED_FIELDS)} FROM lifecycle_events ORDER BY ingest_seq"
    )
    return [
        StoredEvent(
            ingest_seq=row[0],
            event=SignedEvent(*row[1:4]),
            received_at=_parse_time(row[4]),
            columns=dict(zip(INDEXED_FIELDS, row[5:], strict=True)),
        )
        for row in rows
    ]


def _parse_time(text: str) -> datetime:
    """Parse a server timestamp; SQLite's own defaults are UTC without saying so."""
    moment = datetime.fromisoformat(text)
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


# ----------------------------------------------------------------------- integrity


@dataclass(frozen=True)
class BatchCheck:
    """One anchored batch, compared with the events now in the database."""

    record: AnchorRecord
    proven: frozenset[int]  # ingest_seq of the events whose Merkle proof holds
    missing: int
    root_matches: bool

    @property
    def is_intact(self) -> bool:
        """True if every anchored event is present and proven."""
        return len(self.proven) == self.record.commitment.leaf_count


@dataclass
class IntegrityReport:
    """Everything the integrity checks found."""

    failures: list[str] = field(default_factory=list)
    findings: list[tuple[int, Verdict]] = field(default_factory=list)  # by ingest_seq
    batches: list[BatchCheck] = field(default_factory=list)
    faulty: set[int] = field(default_factory=set)  # ingest_seq with unreliable content
    proven: set[int] = field(default_factory=set)
    unanchored: set[int] = field(default_factory=set)

    @property
    def is_intact(self) -> bool:
        """True if no integrity check failed."""
        return not self.failures


def check_integrity(
    db: sqlite3.Connection, stored: Sequence[StoredEvent], ledger: LedgerAnchor
) -> IntegrityReport:
    """Run every integrity check against the database and the ledger."""
    report = IntegrityReport()
    keys = _load_keys(db, stored, report)

    for finding in audit_log([item.event for item in stored], keys):
        item = stored[finding.index]
        report.findings.append((item.ingest_seq, finding.verdict))
        if finding.verdict in _CONTENT_FAULTS:
            report.faulty.add(item.ingest_seq)
        report.failures.append(
            f"{_describe(item)}: {finding.verdict}, {EXPLANATIONS[finding.verdict]}"
        )
    _check_columns(stored, report)
    _check_numbering(stored, report)
    _check_anchors(db, stored, ledger, report)
    return report


def _describe(item: StoredEvent) -> str:
    columns = item.columns
    return f"record {item.ingest_seq} ({columns['device_id']} #{columns['monotonic_seq']})"


def _load_keys(
    db: sqlite3.Connection, stored: Sequence[StoredEvent], report: IntegrityReport
) -> KeyRing:
    """Load all device keys, revoked ones included, and check revocation dates."""
    keys: dict[tuple[str, str], Ed25519PublicKey] = {}
    revoked: dict[tuple[str, str], datetime] = {}
    for device_id, key_id, public_key_text, revoked_at in db.execute(
        "SELECT device_id, key_id, public_key, revoked_at FROM device_keys"
    ):
        try:
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_text))
        except ValueError:
            report.failures.append(f"key {key_id[:12]} of {device_id} is not a valid key")
            continue
        if key_id_for(public_key) != key_id:
            report.failures.append(f"key {key_id[:12]} of {device_id} was replaced")
            continue
        keys[device_id, key_id] = public_key
        if revoked_at is not None:
            revoked[device_id, key_id] = _parse_time(revoked_at)
    for item in stored:
        cutoff = revoked.get((item.columns["device_id"], item.columns["key_id"]))
        if cutoff is not None and item.received_at >= cutoff:
            report.failures.append(f"{_describe(item)}: received after its key was revoked")
    return keys


def differing_columns(item: StoredEvent) -> list[str]:
    """Name the indexed columns that contradict the signed text of one event."""
    try:
        body = item.event.body()
    except MalformedEventError:
        return []  # there is no text to compare with, and the audit reports that
    return [name for name in INDEXED_FIELDS if item.columns[name] != body[name]]


def _check_columns(stored: Sequence[StoredEvent], report: IntegrityReport) -> None:
    """Compare the unsigned, indexed columns with the signed text they repeat."""
    for item in stored:
        differing = differing_columns(item)
        if differing:
            names = ", ".join(differing)
            report.failures.append(f"{_describe(item)}: columns differ from signed text: {names}")


def _check_numbering(stored: Sequence[StoredEvent], report: IntegrityReport) -> None:
    """Report holes in the server's own gapless numbering."""
    expected = 1
    for item in stored:
        if item.ingest_seq != expected:
            report.failures.append(f"records {expected} to {item.ingest_seq - 1} are missing")
        expected = item.ingest_seq + 1


def _check_part_index(by_seq: dict[int, StoredEvent], report: IntegrityReport) -> None:
    """Rebuild the part index from the events and compare it with every published one.

    The index grows from batch to batch, so it stops at the first batch whose events
    are not the anchored ones. That batch has been reported already.
    """
    index = PartIndex()
    for batch in report.batches:
        commitment = batch.record.commitment
        if not batch.root_matches:
            return
        for seq in range(commitment.first_ingest_seq, commitment.last_ingest_seq + 1):
            item = by_seq[seq]
            index.add(item.fields()["part_id"], item.event.event_hash)
        if index.root() != commitment.parts_root:
            report.failures.append(
                f"anchored batch, records {commitment.first_ingest_seq} to"
                f" {commitment.last_ingest_seq}: its part index does not match its events"
            )
            return


def _check_anchors(
    db: sqlite3.Connection,
    stored: Sequence[StoredEvent],
    ledger: LedgerAnchor,
    report: IntegrityReport,
) -> None:
    """Compare the log with what the ledger says was in it."""
    by_seq = {item.ingest_seq: item for item in stored}
    report.unanchored = set(by_seq)
    try:
        records = ledger.records()
    except LedgerError as exc:
        report.failures.append(f"ledger: {exc}")
        records = []

    for record in records:
        batch = _check_batch(by_seq, record)
        commitment = record.commitment
        last = commitment.last_ingest_seq
        report.batches.append(batch)
        report.proven |= batch.proven
        report.unanchored -= set(range(commitment.first_ingest_seq, last + 1))
        if not batch.is_intact:
            if batch.missing:
                reason = f"{batch.missing} missing, so none can be proven"
            elif not batch.root_matches:
                reason = "stored hashes differ from the ledger, so none can be proven"
            else:
                reason = f"{commitment.leaf_count - len(batch.proven)} not as anchored"
            report.failures.append(
                f"anchored batch, records {commitment.first_ingest_seq} to {last}: {reason}"
            )
    _check_part_index(by_seq, report)

    # The ledger is the authority. The batch table only has to agree with it.
    published = {record.tx_ref: record.commitment for record in records}
    for batch_id, tx_ref, *stored_commitment in db.execute(
        "SELECT batch_id, ledger_tx_ref, first_ingest_seq, leaf_count, merkle_root, parts_root"
        " FROM anchor_batches WHERE ledger_tx_ref IS NOT NULL"
    ):
        commitment = published.get(tx_ref)
        if commitment is None:
            report.failures.append(f"batch {batch_id} claims an anchor the ledger does not have")
        elif Commitment(*stored_commitment) != commitment:
            report.failures.append(f"batch {batch_id} differs from its ledger record")


def _check_batch(by_seq: dict[int, StoredEvent], record: AnchorRecord) -> BatchCheck:
    """Prove each event of one batch against the root held by the ledger.

    The tree is built from the stored hashes, but each proof starts from a hash freshly
    computed from the event's text. If a single text was edited, only that event's proof
    fails and the rest of the batch stays proven.
    """
    commitment = record.commitment
    first, count = commitment.first_ingest_seq, commitment.leaf_count
    present = [by_seq[seq].event for seq in range(first, first + count) if seq in by_seq]
    if len(present) < count:
        return BatchCheck(record, frozenset(), count - len(present), root_matches=False)
    try:
        leaves = [bytes.fromhex(event.event_hash) for event in present]
    except ValueError:
        return BatchCheck(record, frozenset(), 0, root_matches=False)
    proven = frozenset(
        first + index
        for index, event in enumerate(present)
        if verify_merkle_proof(
            bytes.fromhex(hash_body(event.canonical_body)),
            index,
            count,
            merkle_proof(leaves, index),
            commitment.merkle_root,
        )
    )
    return BatchCheck(record, proven, 0, merkle_root(leaves) == commitment.merkle_root)


# --------------------------------------------------------------------- consistency


def load_parts(db: sqlite3.Connection) -> list[Part]:
    """Read the serialised parts."""
    rows = db.execute(
        "SELECT part_id, component_type, design_life_hours FROM parts"
        " WHERE tracking_mode = 'SERIALIZED' ORDER BY part_id"
    )
    return [Part(*row) for row in rows]


def load_units(db: sqlite3.Connection) -> dict[str, str]:
    """Return the devices that are built into a machine, with that machine."""
    return dict(
        db.execute("SELECT device_id, machine_id FROM device_keys WHERE machine_id IS NOT NULL")
    )


def find_contradictions(
    db: sqlite3.Connection,
    trusted: Iterable[StoredEvent],
    timeline: Timeline,
    histories: Iterable[PartHistory],
) -> list[str]:
    """List places where the events disagree with each other or with the calendar."""
    warnings = list(timeline.issues)
    warnings += _clock_warnings(trusted)

    occupants: dict[tuple[str, str], str] = {}
    cached = {
        part_id: tuple(rest)
        for part_id, *rest in db.execute(
            "SELECT part_id, status, machine_id, cumulative_hours, rebuild_count"
            " FROM part_current_state"
        )
    }
    for history in histories:
        part_id, stint = history.part.part_id, history.current_stint
        warnings += [f"{part_id}: {issue}" for issue in history.issues]
        if stint is not None and stint.position is not None:
            place = (stint.machine_id, stint.position)
            if place in occupants:
                warnings.append(f"{occupants[place]} and {part_id} are both at {' '.join(place)}")
            occupants[place] = part_id
        replayed = (
            str(history.status),
            stint.machine_id if stint else None,
            history.cumulative_hours,
            history.rebuild_count,
        )
        if part_id in cached and cached[part_id] != replayed:
            warnings.append(f"{part_id}: part_current_state disagrees with the log; rebuild it")
    return warnings


def _clock_warnings(trusted: Iterable[StoredEvent]) -> list[str]:
    """Report device clocks that ran ahead of the server or jumped back."""
    warnings = []
    previous: dict[str, datetime] = {}
    for item in trusted:
        body = item.event.body()
        claimed = datetime.fromisoformat(body["occurred_at"])
        if claimed > item.received_at + CLOCK_TOLERANCE:
            warnings.append(f"{_describe(item)}: dated after the server received it")
        if claimed < previous.get(body["device_id"], claimed) - CLOCK_TOLERANCE:
            warnings.append(f"{_describe(item)}: dated before the device's previous event")
        previous[body["device_id"]] = claimed
    return warnings


# -------------------------------------------------------------------------- report


@dataclass(frozen=True)
class Analysis:
    """Everything the verifier knows about one log."""

    stored: list[StoredEvent]
    report: IntegrityReport
    units: dict[str, str]  # devices built into a machine, with that machine
    timeline: Timeline
    histories: dict[str, PartHistory]
    warnings: list[str]

    def part_worth_showing(self) -> str | None:
        """Pick a part with a faulty event, or else the one that moved the most."""
        for item in self.stored:
            if item.ingest_seq in self.report.faulty and item.columns["part_id"] in self.histories:
                return item.columns["part_id"]
        return max(
            self.histories, key=lambda part_id: len(self.histories[part_id].stints), default=None
        )


def open_log(folder: Path) -> tuple[sqlite3.Connection, LedgerAnchor]:
    """Open a generated log read-only; raise FileNotFoundError if it is not there."""
    database, ledger_file = (folder / DATABASE_FILE).resolve(), folder / LEDGER_FILE
    for path in (database, ledger_file):
        if not path.is_file():
            raise FileNotFoundError(f"{path} not found; run sim.py first")
    ledger = MockLedgerAnchor(ledger_file, clock=lambda: datetime.now(timezone.utc))
    return sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True), ledger


def analyse(db: sqlite3.Connection, ledger: LedgerAnchor) -> Analysis:
    """Check the log, then replay it without the events that failed verification."""
    stored = load_events(db)
    report = check_integrity(db, stored, ledger)
    trusted = [item for item in stored if item.ingest_seq not in report.faulty]
    units = load_units(db)
    timeline = build_timeline((item.event for item in trusted), units)
    histories = {part.part_id: replay_part(part, timeline) for part in load_parts(db)}
    warnings = find_contradictions(db, trusted, timeline, histories.values())
    return Analysis(stored, report, units, timeline, histories, warnings)


def print_integrity(stored: Sequence[StoredEvent], report: IntegrityReport) -> None:
    """Print the tamper-detection and Merkle sections."""
    devices = len({item.columns["device_id"] for item in stored})
    intact_batches = sum(batch.is_intact for batch in report.batches)
    print("INTEGRITY")
    print(f"  Events             {len(stored)} from {devices} devices")
    print(f"  Unreliable events  {len(report.faulty)}")
    print(f"  Anchored batches   {len(report.batches)}, of which {intact_batches} fully proven")
    print(f"  Merkle proofs      {len(report.proven)} events proven against the ledger")
    print(
        f"  Not yet anchored   {len(report.unanchored)} newest events, which could be removed"
        " unnoticed"
    )
    for failure in report.failures:
        print(f"  FAIL  {failure}")


def print_contradictions(warnings: Sequence[str]) -> None:
    """Print the consistency section."""
    print("\nCONSISTENCY")
    if not warnings:
        print("  No contradictions between events. That does not make them true.")
    for warning in warnings:
        print(f"  WARN  {warning}")


def print_passport(
    db: sqlite3.Connection,
    part_id: str,
    stored: Sequence[StoredEvent],
    report: IntegrityReport,
    timeline: Timeline,
    histories: dict[str, PartHistory],
) -> None:
    """Print one part's identity, history, remaining life and evidence status."""
    mode, component_type, maker, part_number, serial_no, lot_no = db.execute(
        "SELECT tracking_mode, component_type, manufacturer, part_number, serial_no, lot_no"
        " FROM parts WHERE part_id = ?",
        (part_id,),
    ).fetchone()
    print(f"\nPART PASSPORT  {part_id}")
    marking = f"serial {serial_no}" if mode == "SERIALIZED" else f"lot {lot_no}"
    print(f"  Identity           {component_type}, {maker} {part_number}, {marking}")
    if mode == "SERIALIZED":
        print_history(histories[part_id], timeline)
    else:
        machines = sorted(
            {
                entry.machine_id
                for entry in timeline.effective
                if entry.part_id == part_id and entry.event_type == EventType.INSTALL
            }
        )
        print(f"  Lot fitted to      {', '.join(machines) or 'no machine'}")
        print("  Remaining life     not estimated: items within a lot cannot be told apart")

    own = {item.ingest_seq for item in stored if item.columns["part_id"] == part_id}
    print(
        f"  Evidence           {len(own)} events name this part:"
        f" {len(own & report.proven)} proven by Merkle proof,"
        f" {len(own & report.unanchored)} not yet anchored"
    )
    if own & report.faulty:
        numbers = ", ".join(str(seq) for seq in sorted(own & report.faulty))
        print(f"  FAIL  record {numbers} failed verification and is left out of this passport")


def print_history(history: PartHistory, timeline: Timeline) -> None:
    """Print where a serialised part has been, its age and its remaining life."""
    stint = history.current_stint
    place = f" on {stint.machine_id} at {stint.position}" if stint else ""
    print(f"  Status             {history.status}{place}")
    for number, past in enumerate(history.stints):
        label = "Fitted to" if number == 0 else ""
        until = f"{past.removed_at:%Y-%m-%d}" if past.removed_at else "now"
        period = f"{past.installed_at:%Y-%m-%d} to {until}"
        print(f"  {label:<17}  {past.machine_id} {past.position}, {period}, {past.hours} h")
    total, measured = history.cumulative_hours, history.measured_hours
    share = 100 * measured // total if total else 0
    print(f"  Cumulative hours   {total} h (a rebuild never resets this)")
    print(f"                     {measured} h ({share}%) measured by the machines themselves")
    print(
        f"  Rebuilds           {history.rebuild_count},"
        f" of which {history.confirmed_rebuild_count} confirmed by a second person"
    )
    print(f"  Effective age      {history.effective_age_hours} h")
    if history.cautious_age_hours != history.effective_age_hours:
        print(f"                     {history.cautious_age_hours} h without unconfirmed rebuilds")
    if history.part.design_life_hours is None:
        print("  Remaining life     not estimated: no design life on file")
        return
    print(f"  Design life        {history.part.design_life_hours} h")
    if history.status is PartStatus.RETIRED:
        print("  Remaining life     none: the part is retired")
        return
    estimate = estimate_remaining_life(history, timeline)
    print(
        f"  Remaining life     {estimate.remaining_low_hours} to"
        f" {estimate.remaining_high_hours} h, nominal {estimate.remaining_nominal_hours} h"
    )
    print("                     (from assumed percentages, not fitted to failure data)")
    print(f"  Model              {estimate.model_version}")
    print(f"  Dataset hash       {estimate.dataset_hash}")


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: 0 if intact, 1 if not, 2 if it could not be checked."""
    parser = argparse.ArgumentParser(description="Verify a maintenance log and show one part.")
    parser.add_argument("folder", type=Path, nargs="?", default=Path("demo"))
    parser.add_argument("--part", help="part to show (default: an interesting one)")
    args = parser.parse_args(argv)

    try:
        db, ledger = open_log(args.folder)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.part and not db.execute(
            "SELECT 1 FROM parts WHERE part_id = ?", (args.part,)
        ).fetchone():
            print(f"error: no part {args.part!r} on file", file=sys.stderr)
            return 2
        analysis = analyse(db, ledger)
        report = analysis.report
        print_integrity(analysis.stored, report)
        print_contradictions(analysis.warnings)
        part_id = args.part or analysis.part_worth_showing()
        if part_id is not None:
            print_passport(
                db, part_id, analysis.stored, report, analysis.timeline, analysis.histories
            )
    finally:
        db.close()

    print(f"\nRESULT  {'INTACT' if report.is_intact else 'NOT INTACT, see the lines marked FAIL'}")
    print("  This covers the records only. It cannot show that the work was done or that")
    print("  a meter reading was right.")
    return 0 if report.is_intact else 1


if __name__ == "__main__":
    sys.exit(main())
