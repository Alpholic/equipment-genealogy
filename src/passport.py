"""One part's history as a file that a buyer can check without seeing the rest of the log.

    python src/passport.py export demo HP-210-0002
    python src/passport.py check demo/HP-210-0002.passport.json --ledger demo/ledger.jsonl

The seller exports the file. The buyer checks it against the ledger, whose records must
come from the ledger itself and not from the seller.

A valid passport shows that its events are the ones that were signed and anchored, and
that no event about this part has been left out. The second half is what sellers have a
motive to get wrong, and it is why each anchor carries a part index.

It does not show that the events are true, and it leaves some things to the buyer:

* The nameplate, the design life, and which device each key belongs to are the seller's
  word.
* So is the honesty of the part index at the time it was anchored. ``verify.py`` checks
  it, but needs the whole log.
* For a part that is still on a machine, hours are counted up to the last reading in the
  file. That reading is about the machine, so the index does not cover it. The buyer
  should compare it with the machine's own meter.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from anchor import AnchorRecord, LedgerAnchor, LedgerError, MockLedgerAnchor, PartIndex
from crypto_log import (
    EventType,
    KeyRing,
    SignedEvent,
    Verdict,
    hash_body,
    key_id_for,
    merkle_proof,
    verify_event,
    verify_merkle_proof,
)
from life_model import Entry, Part, PartHistory, Timeline, build_timeline, replay_part
from verify import EXPLANATIONS, StoredEvent, analyse, open_log, print_history

FORMAT = "equipment-genealogy/passport/v1"


class PassportError(ValueError):
    """The passport cannot be made, or the file is not a passport."""


# ------------------------------------------------------------------------ exporting


def export_passport(db: sqlite3.Connection, ledger: LedgerAnchor, part_id: str) -> str:
    """Return the passport of one serialised part as JSON text.

    It covers the log up to the newest anchor; later events cannot be proven yet. Raises
    PassportError if any event it needs fails verification.
    """
    analysis = analyse(db, ledger)
    records = ledger.records()
    if part_id not in analysis.histories:
        raise PassportError(f"no serialised part {part_id!r} on file")
    if not records:
        raise PassportError("nothing has been anchored yet")
    newest = records[-1]
    anchored = {
        item.ingest_seq: item
        for item in analysis.stored
        if item.ingest_seq <= newest.commitment.last_ingest_seq
    }
    own = {seq for seq, item in anchored.items() if item.fields()["part_id"] == part_id}
    if not own:
        raise PassportError(f"no anchored event names {part_id}")

    part = analysis.histories[part_id].part
    reliable = [item for seq, item in anchored.items() if seq not in analysis.report.faulty]
    timeline = build_timeline((item.event for item in reliable), analysis.units)
    history = replay_part(part, timeline)
    by_hash = {item.event.event_hash: seq for seq, item in anchored.items()}
    readings = {by_hash[entry.event_hash] for entry in _readings_needed(history, timeline)}

    needed = sorted(own | readings)
    unproven = [str(seq) for seq in needed if seq not in analysis.report.proven]
    if unproven:
        raise PassportError(f"record {', '.join(unproven)} cannot be proven against the ledger")
    index = PartIndex()
    for item in anchored.values():
        index.add(item.fields()["part_id"], item.event.event_hash)
    position, part_count, proof = index.prove(part_id)

    text = json.dumps(
        {
            "format": FORMAT,
            "part": _nameplate(db, part_id),
            "keys": _keys(db, {anchored[seq].fields()["device_id"] for seq in needed}),
            "events": [_with_proof(seq, anchored, records) for seq in needed],
            "index": {
                "tx_ref": newest.tx_ref,
                "position": position,
                "part_count": part_count,
                "proof": proof,
            },
        },
        ensure_ascii=False,
        indent=1,
    )
    # Never hand out a file that would fail the buyer's check or tell another story.
    check = check_passport(text, ledger)
    if check.failures or check.history != history:
        raise PassportError("; ".join(check.failures) or "the log contradicts itself here")
    return text


def _readings_needed(history: PartHistory, timeline: Timeline) -> list[Entry]:
    """Pick the few meter readings of the machines that this part's hours rest on.

    Installing and removing a part records the meter, so a finished stint needs no others.
    The current stint needs the latest reading. Measured hours need the machine's own
    first and last reading of each stint.
    """
    corrected = {entry.corrects_event_id for entry in timeline.recorded}
    needed = []
    for stint in history.stints:
        during = [
            entry
            for entry in timeline.effective
            if entry.event_type == EventType.METER_READING
            and entry.machine_id == stint.machine_id
            and entry.meter_hours is not None
            and entry.event_id not in corrected
            and stint.installed_at <= entry.occurred_at
            and (stint.removed_at is None or entry.occurred_at <= stint.removed_at)
        ]
        measured = [entry for entry in during if entry.is_measured]
        needed += measured[:1] + measured[-1:]
        if stint is history.current_stint:
            needed += during[-1:]
    return needed


def _nameplate(db: sqlite3.Connection, part_id: str) -> dict[str, Any]:
    names = (
        "part_id",
        "component_type",
        "manufacturer",
        "part_number",
        "serial_no",
        "design_life_hours",
    )
    row = db.execute(
        f"SELECT {', '.join(names)} FROM parts WHERE part_id = ?", (part_id,)
    ).fetchone()
    return dict(zip(names, row, strict=True))


def _keys(db: sqlite3.Connection, device_ids: set[str]) -> list[dict[str, Any]]:
    rows = db.execute(
        "SELECT device_id, machine_id, public_key FROM device_keys ORDER BY device_id, key_id"
    )
    names = ("device_id", "machine_id", "public_key")
    return [dict(zip(names, row, strict=True)) for row in rows if row[0] in device_ids]


def _with_proof(
    seq: int, anchored: dict[int, StoredEvent], records: Sequence[AnchorRecord]
) -> dict[str, Any]:
    """Return one event with the proof that ties it to its batch."""
    record = _covering(seq, records)
    assert record is not None, "every proven event has a batch"
    first, last = record.commitment.first_ingest_seq, record.commitment.last_ingest_seq
    leaves = [bytes.fromhex(anchored[n].event.event_hash) for n in range(first, last + 1)]
    return {
        "ingest_seq": seq,
        "canonical_body": anchored[seq].event.canonical_body,
        "signature": anchored[seq].event.signature,
        "proof": merkle_proof(leaves, seq - first),
    }


def _covering(seq: int, records: Sequence[AnchorRecord]) -> AnchorRecord | None:
    """Return the first ledger record whose batch contains an event."""
    for record in records:
        if record.commitment.first_ingest_seq <= seq <= record.commitment.last_ingest_seq:
            return record
    return None


# ------------------------------------------------------------------------- checking


@dataclass(frozen=True)
class PassportCheck:
    """The outcome of checking one passport.

    ``history`` is only worth reading if there are no failures. ``newer_records`` counts
    the ledger records made since the passport; anything may have happened in them.
    """

    nameplate: dict[str, Any]
    failures: tuple[str, ...]
    event_count: int
    complete_until: str | None
    newer_records: int
    timeline: Timeline
    history: PartHistory

    @property
    def is_valid(self) -> bool:
        """True if everything checks out and the ledger has nothing newer."""
        return not self.failures and self.newer_records == 0


@dataclass(frozen=True)
class _Bundle:
    """The contents of a passport file, with every field's type checked."""

    nameplate: dict[str, Any]
    part: Part
    keys: KeyRing
    units: dict[str, str]
    events: list[tuple[int, SignedEvent, list[str]]]
    tx_ref: str
    position: int
    part_count: int
    index_proof: list[str]


def check_passport(text: str, ledger: LedgerAnchor) -> PassportCheck:
    """Check a passport against the ledger; raise PassportError if it is not one."""
    bundle = _read(text)
    records = ledger.records()
    failures: list[str] = []
    signed = []
    for seq, event, proof in bundle.events:
        verdict = verify_event(event, bundle.keys)
        if verdict is not Verdict.OK:
            failures.append(f"record {seq}: {verdict}, {EXPLANATIONS[verdict]}")
            continue
        signed.append(event)
        record = _covering(seq, records)
        if record is None or not verify_merkle_proof(
            bytes.fromhex(event.event_hash),
            seq - record.commitment.first_ingest_seq,
            record.commitment.leaf_count,
            proof,
            record.commitment.merkle_root,
        ):
            failures.append(f"record {seq}: the ledger does not confirm this event")

    index = PartIndex()
    for event in signed:
        if event.body()["part_id"] == bundle.part.part_id:
            index.add(bundle.part.part_id, event.event_hash)
    # The entry names its part, so where it sits in the tree is of no interest. That is
    # why position and part_count may come from the seller.
    place = next((n for n, record in enumerate(records) if record.tx_ref == bundle.tx_ref), None)
    complete_until = None
    if place is None:
        failures.append("the ledger has no record of the anchor this passport refers to")
    elif not verify_merkle_proof(
        index.leaf(bundle.part.part_id),
        bundle.position,
        bundle.part_count,
        bundle.index_proof,
        records[place].commitment.parts_root,
    ):
        failures.append("events about this part were left out, added or moved")
    else:
        complete_until = records[place].anchored_at

    timeline = build_timeline(signed, bundle.units)
    return PassportCheck(
        nameplate=bundle.nameplate,
        failures=tuple(failures),
        event_count=len(bundle.events),
        complete_until=complete_until,
        newer_records=len(records) - 1 - place if place is not None else 0,
        timeline=timeline,
        history=replay_part(bundle.part, timeline),
    )


def _read(text: str) -> _Bundle:
    """Parse a passport from an untrusted source."""
    try:
        data = json.loads(text)
        if data["format"] != FORMAT:
            raise PassportError(f"not a passport in the format {FORMAT}")
        nameplate, index = data["part"], data["index"]
        design_life = nameplate["design_life_hours"]
        if design_life is not None and _integer(design_life) == 0:
            raise ValueError("design life must be positive")
        keys, units = {}, {}
        for key in data["keys"]:
            device_id = _text(key["device_id"])
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key["public_key"]))
            keys[device_id, key_id_for(public_key)] = public_key
            if key["machine_id"] is not None:
                units[device_id] = _text(key["machine_id"])
        events = []
        for event in data["events"]:
            body = _text(event["canonical_body"])
            signed = SignedEvent(body, hash_body(body), _text(event["signature"]))
            events.append((_integer(event["ingest_seq"]), signed, _texts(event["proof"])))
        numbers = [seq for seq, _, _ in events]
        if any(later <= earlier for earlier, later in zip(numbers, numbers[1:], strict=False)):
            raise ValueError("events are repeated or out of order")
        return _Bundle(
            nameplate={name: str(value) for name, value in nameplate.items()},
            part=Part(
                _text(nameplate["part_id"]), _text(nameplate["component_type"]), design_life
            ),
            keys=keys,
            units=units,
            events=events,
            tx_ref=_text(index["tx_ref"]),
            position=_integer(index["position"]),
            part_count=_integer(index["part_count"]),
            index_proof=_texts(index["proof"]),
        )
    except PassportError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise PassportError(f"not a readable passport ({type(exc).__name__}: {exc})") from exc


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError("text expected")
    return value


def _texts(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise TypeError("list expected")
    return [_text(item) for item in value]


def _integer(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 2**53:
        raise TypeError("whole number expected")
    return value


# ---------------------------------------------------------------------- command line


def print_check(check: PassportCheck) -> None:
    """Print the outcome, and the history only if it can be relied on."""
    plate = check.nameplate
    print(f"PASSPORT CHECK  {plate['part_id']}")
    for failure in check.failures:
        print(f"  FAIL  {failure}")
    if check.failures:
        print("\nRESULT  NOT VALID. The history is not shown, because it cannot be relied on.")
        return
    print(f"  OK    all {check.event_count} events are signed and confirmed by the ledger")
    print(f"  OK    no event about this part is left out, up to {check.complete_until}")
    for issue in (*check.timeline.issues, *check.history.issues):
        print(f"  WARN  {issue}")
    print("\nHISTORY")
    print(
        f"  Identity           {plate['component_type']}, {plate['manufacturer']}"
        f" {plate['part_number']}, serial {plate['serial_no']}"
    )
    print_history(check.history, check.timeline)
    print("  On the seller's word: identity, design life, and which device signed for whom")
    if check.history.current_stint is not None:
        reading = _last_reading(check.history.current_stint.machine_id, check.timeline)
        if reading is not None:
            print(
                f"  Hours are counted up to {reading.meter_hours} h on the meter of"
                f" {reading.machine_id}, {reading.occurred_at:%Y-%m-%d}."
            )
            print("  Compare that with the machine.")
    if check.newer_records:
        print(f"\nRESULT  OUT OF DATE. The ledger has {check.newer_records} newer records, which")
        print("  may include events about this part. Ask the seller for a current passport.")
        return
    print("\nRESULT  VALID")
    print("  This covers the records only. It cannot show that the work was done or that")
    print("  a meter reading was right.")


def _last_reading(machine_id: str, timeline: Timeline) -> Entry | None:
    readings = [
        entry
        for entry in timeline.effective
        if entry.machine_id == machine_id and entry.meter_hours is not None
    ]
    return readings[-1] if readings else None


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: 0 if valid or written, 1 if not valid, 2 on other errors."""
    parser = argparse.ArgumentParser(description="Export or check the passport of one part.")
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="write a passport from a log")
    export.add_argument("folder", type=Path)
    export.add_argument("part")
    export.add_argument("--out", type=Path, help="default: <folder>/<part>.passport.json")
    check = commands.add_parser("check", help="check a passport against the ledger")
    check.add_argument("passport", type=Path)
    check.add_argument("--ledger", type=Path, required=True, help="the ledger's records")
    args = parser.parse_args(argv)
    try:
        if args.command == "export":
            db, ledger = open_log(args.folder)
            try:
                text = export_passport(db, ledger, args.part)
            finally:
                db.close()
            out = args.out or args.folder / f"{args.part}.passport.json"
            out.write_text(text, encoding="utf-8", newline="\n")
            print(f"Wrote {out}")
            print(f"It covers the log up to {ledger.records()[-1].anchored_at}, the newest anchor.")
            return 0
        if not args.ledger.is_file():
            raise FileNotFoundError(f"{args.ledger} not found")
        ledger = MockLedgerAnchor(args.ledger, clock=lambda: datetime.now(timezone.utc))
        result = check_passport(args.passport.read_text(encoding="utf-8"), ledger)
    except (OSError, ValueError, LedgerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print_check(result)
    return 0 if result.is_valid else 1


if __name__ == "__main__":
    sys.exit(main())
