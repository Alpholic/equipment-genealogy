"""Synthetic data: three years of maintenance on a fleet of 12 excavators.

Every machine, part number, design life and reading here is invented. The data
exercises the pipeline; it says nothing about real components.

Four field tablets (three machines each) and one workshop tablet sign events into
their own offline queues and upload whenever they happen to have a network. Two more
sources do not depend on them: nine of the machines have a unit that signs its own hour
meter, and an inspector confirms some of the workshop's rebuilds. Two things go wrong on
purpose:

* One upload arrives with its last two events swapped. The server answers SEQ_GAP to
  the early one and accepts it on the next upload, so the stored log ends up correct.
* After everything is anchored, someone with database access turns a failed pump
  inspection into a pass. ``verify.py`` finds it.

The same seed always gives the same data (on the same Python version).

    python src/sim.py --out demo
"""

from __future__ import annotations

import argparse
import json
import random
import sqlite3
import sys
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from anchor import MockLedgerAnchor, anchor_new_events
from crypto_log import (
    INDEXED_FIELDS,
    ChainHead,
    EventType,
    MalformedEventError,
    SignedEvent,
    Verdict,
    admit_event,
    format_utc,
    key_id_for,
    public_key_hex,
    sign_event,
)
from life_model import Part, build_timeline, replay_part
from offline_queue import OfflineQueue, parse_batch

DATABASE_FILE = "server.db"
LEDGER_FILE = "ledger.jsonl"

MACHINE_COUNT = 12
MACHINES_PER_TABLET = 3
VISIT_COUNT = 78  # one visit per machine every two weeks, for three years
VISIT_INTERVAL = timedelta(weeks=2)
VISIT_SLOT = timedelta(hours=4)  # longer than any visit, so a tablet's visits never overlap
START = datetime(2023, 1, 2, 7, 0, tzinfo=timezone.utc)
SERVICE_INTERVAL_HOURS = 500
UNIT_INTERVAL = 2  # machine units report on every second visit
CONFIRMED_REBUILD_SHARE = 0.85

# mount position -> (component type, part number, design life in hours)
COMPONENTS = {
    "ENGINE": ("ENGINE", "EN-400", 12_000),
    "MAIN_PUMP": ("HYDRAULIC_PUMP", "HP-210", 10_000),
    "SWING_MOTOR": ("SWING_MOTOR", "SM-115", 11_000),
    "FINAL_DRIVE_L": ("FINAL_DRIVE", "FD-330", 9_000),
    "FINAL_DRIVE_R": ("FINAL_DRIVE", "FD-330", 9_000),
}


# ----------------------------------------------------------------- stand-in server


def open_database(path: str | Path) -> sqlite3.Connection:
    """Create a server database from the portable part of schema.sql."""
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    db = sqlite3.connect(path)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(schema.split("-- @postgres-only")[0])
    for operation in ("UPDATE", "DELETE"):
        db.execute(
            f"CREATE TRIGGER lifecycle_events_no_{operation.lower()}"
            f" BEFORE {operation} ON lifecycle_events"
            " BEGIN SELECT RAISE(ABORT, 'lifecycle_events is append-only'); END"
        )
    return db


class Server:
    """The receiving end: checks uploads and appends what is acceptable to the log."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def register_device(
        self,
        device_id: str,
        public_key: Ed25519PublicKey,
        at: datetime,
        machine_id: str | None = None,
    ) -> None:
        """Put a device's public key on file. A unit built into a machine names it."""
        key = (key_id_for(public_key), device_id, machine_id, public_key_hex(public_key))
        with self.db:
            self.db.execute(
                "INSERT INTO device_keys (key_id, device_id, machine_id, public_key,"
                " registered_at) VALUES (?, ?, ?, ?, ?)",
                (*key, format_utc(at)),
            )

    def receive(self, batch_text: str, received_at: datetime) -> dict[str, str]:
        """Process one uploaded batch in one transaction and return the receipt."""
        events = parse_batch(batch_text)
        with self.db:
            return {
                event.event_hash: str(self._ingest(event, format_utc(received_at)))
                for event in events
            }

    def _ingest(self, event: SignedEvent, received_at: str) -> Verdict:
        try:
            body = event.body()
        except MalformedEventError:
            return Verdict.MALFORMED
        keys = {
            (device_id, key_id): Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key))
            for device_id, key_id, public_key in self.db.execute(
                "SELECT device_id, key_id, public_key FROM device_keys"
                " WHERE device_id = ? AND (revoked_at IS NULL OR revoked_at > ?)",
                (body["device_id"], received_at),
            )
        }
        last = self.db.execute(
            "SELECT monotonic_seq, event_hash FROM lifecycle_events"
            " WHERE device_id = ? ORDER BY monotonic_seq DESC LIMIT 1",
            (body["device_id"],),
        ).fetchone()
        known = self.db.execute(
            "SELECT event_id, event_hash FROM lifecycle_events WHERE event_id = ?",
            (body["event_id"],),
        )
        head = ChainHead(body["device_id"], *(last or ()))
        verdict = admit_event(event, keys, head, dict(known))
        if verdict is Verdict.OK and not self._references_exist(body):
            verdict = Verdict.UNKNOWN_REFERENCE
        if verdict is Verdict.OK:
            row = {field_name: body[field_name] for field_name in INDEXED_FIELDS} | {
                "event_hash": event.event_hash,
                "signature": event.signature,
                "canonical_body": event.canonical_body,
                "received_at": received_at,
            }
            self.db.execute(
                f"INSERT INTO lifecycle_events (ingest_seq, {', '.join(row)})"
                " VALUES ((SELECT coalesce(max(ingest_seq), 0) + 1 FROM lifecycle_events),"
                f" {', '.join('?' * len(row))})",
                tuple(row.values()),
            )
        return verdict

    def _references_exist(self, body: dict[str, Any]) -> bool:
        queries = {
            "part_id": "SELECT 1 FROM parts WHERE part_id = ?",
            "machine_id": "SELECT 1 FROM machines WHERE machine_id = ?",
            "corrects_event_id": "SELECT 1 FROM lifecycle_events WHERE event_id = ?",
        }
        return all(
            body[name] is None or self.db.execute(query, (body[name],)).fetchone()
            for name, query in queries.items()
        )

    def rebuild_current_state(self) -> None:
        """Recompute the part_current_state cache from the log."""
        rows = self.db.execute(
            "SELECT canonical_body, event_hash, signature FROM lifecycle_events ORDER BY ingest_seq"
        ).fetchall()
        timeline = build_timeline(SignedEvent(*row) for row in rows)
        last_event = {
            entry.part_id: entry.event_id for entry in timeline.recorded if entry.part_id
        }
        parts = self.db.execute(
            "SELECT part_id, component_type, design_life_hours FROM parts"
            " WHERE tracking_mode = 'SERIALIZED' ORDER BY part_id"
        ).fetchall()
        with self.db:
            self.db.execute("DELETE FROM part_current_state")
            for part in parts:
                history = replay_part(Part(*part), timeline)
                stint = history.current_stint
                self.db.execute(
                    "INSERT INTO part_current_state VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        history.part.part_id,
                        str(history.status),
                        stint.machine_id if stint else None,
                        stint.position if stint else None,
                        history.cumulative_hours,
                        history.rebuild_count,
                        last_event.get(history.part.part_id),
                        len(rows),
                    ),
                )


# --------------------------------------------------------------------------- fleet


@dataclass
class Device:
    """A tablet or unit: a signing key, an offline queue and a clock that is slightly off."""

    device_id: str
    actor_id: str
    key: Ed25519PrivateKey
    queue: OfflineQueue
    clock_error: timedelta
    rng: random.Random

    def record(self, at: datetime, event_type: EventType, **fields: Any) -> SignedEvent:
        """Sign an event into the queue, stamped with this device's own clock."""
        event_id = str(uuid.UUID(int=self.rng.getrandbits(128), version=4))
        return self.queue.record(
            lambda head: sign_event(
                self.key,
                head,
                event_type=event_type,
                occurred_at=at + self.clock_error,
                actor_id=self.actor_id,
                event_id=event_id,
                **fields,
            )
        )


@dataclass
class FittedPart:
    """What the simulation knows about a part, including what no log would show."""

    part_id: str
    component_type: str
    hours_since_overhaul: int = 0
    wears_out_at: int = 0


@dataclass
class Machine:
    """An excavator with its hour meter and the parts fitted to it."""

    machine_id: str
    tablet: Device
    unit: Device | None = None
    meter: int = 0
    next_service_at: int = SERVICE_INTERVAL_HOURS
    fitted: dict[str, FittedPart] = field(default_factory=dict)


@dataclass(frozen=True)
class SimulationSummary:
    """What was generated, including the two planted faults."""

    database: Path
    ledger: Path
    event_count: int
    batch_count: int
    verdicts: Counter[str]
    out_of_order_event_id: str
    tampered_ingest_seq: int | None
    tampered_part_id: str | None


class _Fleet:
    """Runs the fleet forward in time."""

    def __init__(self, server: Server, seed: int) -> None:
        self.server = server
        # Seeded, predictable keys are fine for invented data and nothing else.
        self.rng = random.Random(seed)
        # Separate, so that evidence can be added or removed without changing the story.
        self.evidence_rng = random.Random(f"witness {seed}")
        self.serials: Counter[str] = Counter()
        self.spares: list[FittedPart] = []
        self.in_workshop: list[FittedPart] = []
        self.verdicts: Counter[str] = Counter()
        self.out_of_order_event_id: str | None = None

        tablet_count = MACHINE_COUNT // MACHINES_PER_TABLET
        self.tablets = [
            self._new_device(f"TAB-{n}", f"tech-{n}") for n in range(1, tablet_count + 1)
        ]
        self.workshop = self._new_device("SHOP-1", "tech-shop")
        self.inspector = self._new_device("QA-1", "inspector-1", self.evidence_rng)
        self.machines = [self._new_machine(number) for number in range(1, MACHINE_COUNT + 1)]
        with server.db:
            server.db.execute(
                "INSERT INTO parts (part_id, tracking_mode, component_type, manufacturer,"
                " part_number, lot_no) VALUES"
                " ('OF-10-LOT-A', 'LOT', 'OIL_FILTER', 'Example Parts', 'OF-10', 'LOT-A')"
            )

    # ------------------------------------------------------------------ registration

    def _new_device(
        self,
        device_id: str,
        actor_id: str,
        rng: random.Random | None = None,
        machine_id: str | None = None,
    ) -> Device:
        rng = rng or self.rng
        key = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
        self.server.register_device(device_id, key.public_key(), START, machine_id)
        clock_error = timedelta(seconds=rng.randint(-120, 120))
        queue = OfflineQueue(":memory:", device_id)
        return Device(device_id, actor_id, key, queue, clock_error, rng)

    def _new_machine(self, number: int) -> Machine:
        machine = Machine(f"EX-{number:02d}", self.tablets[(number - 1) // MACHINES_PER_TABLET])
        with self.server.db:
            self.server.db.execute(
                "INSERT INTO machines VALUES (?, 'Example Heavy', 'XH-350', ?, ?)",
                (machine.machine_id, f"XH350-{number:05d}", format_utc(START)),
            )
        if number % 4 != 0:
            unit_id = f"UNIT-{machine.machine_id}"
            machine.unit = self._new_device(
                unit_id, unit_id, self.evidence_rng, machine.machine_id
            )
            self._report_meter(machine, START + timedelta(minutes=10 * number + 9))
        for minute, position in enumerate(COMPONENTS):
            part = self._new_part(position)
            self._install(machine, position, part, START + timedelta(minutes=10 * number + minute))
        return machine

    def _new_part(self, position: str) -> FittedPart:
        component_type, part_number, design_life = COMPONENTS[position]
        self.serials[part_number] += 1
        serial = f"{self.serials[part_number]:04d}"
        part = FittedPart(f"{part_number}-{serial}", component_type)
        part.wears_out_at = design_life * self.rng.randint(45, 75) // 100
        with self.server.db:
            self.server.db.execute(
                "INSERT INTO parts (part_id, tracking_mode, component_type, manufacturer,"
                " part_number, serial_no, design_life_hours)"
                " VALUES (?, 'SERIALIZED', ?, 'Example Parts', ?, ?, ?)",
                (part.part_id, component_type, part_number, serial, design_life),
            )
        return part

    # ------------------------------------------------------------------- maintenance

    def _install(self, machine: Machine, position: str, part: FittedPart, at: datetime) -> None:
        machine.tablet.record(
            at,
            EventType.INSTALL,
            part_id=part.part_id,
            machine_id=machine.machine_id,
            payload={"meter_hours": machine.meter, "position": position},
        )
        machine.fitted[position] = part

    def visit(self, machine: Machine, at: datetime, mistype: bool) -> None:
        """Read the meter, service the machine if due, and swap worn components."""
        ran = self.rng.randint(90, 150)
        machine.meter += ran
        for part in machine.fitted.values():
            part.hours_since_overhaul += ran
        self._read_meter(machine, at, mistype)

        if machine.meter >= machine.next_service_at:
            machine.next_service_at += SERVICE_INTERVAL_HOURS
            machine.tablet.record(
                at + timedelta(minutes=20),
                EventType.INSTALL,
                part_id="OF-10-LOT-A",
                machine_id=machine.machine_id,
                payload={"meter_hours": machine.meter, "position": "OIL_FILTER"},
            )
            position = self.rng.choice(list(COMPONENTS))
            if not self._is_worn(machine.fitted[position]):
                self._inspect(machine, machine.fitted[position], at + timedelta(minutes=30), "OK")

        if self.rng.random() < 0.05:
            machine.tablet.record(
                at + timedelta(minutes=45),
                EventType.REPAIR,
                part_id=machine.fitted["MAIN_PUMP"].part_id,
                machine_id=machine.machine_id,
                payload={"meter_hours": machine.meter, "work": "shaft seal replaced"},
            )

        for number, position in enumerate(COMPONENTS):
            if self._is_worn(machine.fitted[position]):
                self._swap(machine, position, at + timedelta(minutes=60 + 30 * number))

    def _read_meter(self, machine: Machine, at: datetime, mistype: bool) -> None:
        typed = machine.meter + 1000 if mistype else machine.meter
        reading = machine.tablet.record(
            at,
            EventType.METER_READING,
            machine_id=machine.machine_id,
            payload={"meter_hours": typed},
        )
        if mistype:
            machine.tablet.record(
                at + timedelta(minutes=5),
                EventType.CORRECTION,
                machine_id=machine.machine_id,
                corrects_event_id=reading.body()["event_id"],
                payload={
                    "reason": "meter reading mistyped",
                    "replacement_payload": {"meter_hours": machine.meter},
                },
            )

    def _report_meter(self, machine: Machine, at: datetime) -> None:
        """Let the machine's own unit sign the hour meter, if it has one."""
        if machine.unit is not None:
            machine.unit.record(
                at,
                EventType.METER_READING,
                machine_id=machine.machine_id,
                payload={"meter_hours": machine.meter},
            )

    def report_meters(self, day: datetime) -> None:
        """Let every unit report once the day's work on the machines is done."""
        for machine in self.machines:
            self._report_meter(machine, day + MACHINES_PER_TABLET * VISIT_SLOT)

    def _is_worn(self, part: FittedPart) -> bool:
        return part.hours_since_overhaul >= part.wears_out_at

    def _inspect(self, machine: Machine, part: FittedPart, at: datetime, result: str) -> None:
        machine.tablet.record(
            at,
            EventType.INSPECT,
            part_id=part.part_id,
            machine_id=machine.machine_id,
            payload={"meter_hours": machine.meter, "result": result},
        )

    def _swap(self, machine: Machine, position: str, at: datetime) -> None:
        """Replace a worn part, preferring a rebuilt spare over a new one."""
        worn = machine.fitted[position]
        self._inspect(machine, worn, at, "WORN")
        machine.tablet.record(
            at + timedelta(minutes=10),
            EventType.REMOVE,
            part_id=worn.part_id,
            machine_id=machine.machine_id,
            payload={"meter_hours": machine.meter, "reason": "worn"},
        )
        self.in_workshop.append(worn)
        spare = next((s for s in self.spares if s.component_type == worn.component_type), None)
        if spare is None:
            spare = self._new_part(position)
        else:
            self.spares.remove(spare)
        self._install(machine, position, spare, at + timedelta(minutes=20))

    def work_in_shop(self, at: datetime) -> None:
        """Rebuild the parts that came in, except the few that are beyond repair."""
        for number, part in enumerate(self.in_workshop):
            done_at = at + timedelta(minutes=30 * number)
            if self.rng.random() < 0.15:
                self.workshop.record(
                    done_at,
                    EventType.RETIRE,
                    part_id=part.part_id,
                    payload={"reason": "beyond repair"},
                )
                continue
            rebuild = self.workshop.record(
                done_at,
                EventType.REBUILD,
                part_id=part.part_id,
                payload={"work_order": f"WO-{self.rng.randint(10_000, 99_999)}"},
            )
            if self.evidence_rng.random() < CONFIRMED_REBUILD_SHARE:
                self.inspector.record(
                    done_at + timedelta(minutes=20),
                    EventType.CONFIRM,
                    part_id=part.part_id,
                    payload={"confirms_event_hash": rebuild.event_hash},
                )
            part.wears_out_at = part.wears_out_at * self.rng.randint(50, 80) // 100
            part.hours_since_overhaul = 0
            self.spares.append(part)
        self.in_workshop.clear()

    # ----------------------------------------------------------------------- syncing

    def sync(self, device: Device, at: datetime, may_swap: bool = False) -> None:
        """Upload everything the device has pending; plant the out-of-order pair once."""
        while (batch := device.queue.export_batch()) is not None:
            if may_swap and self.out_of_order_event_id is None and len(parse_batch(batch)) > 1:
                batch, early = _swap_last_two(batch)
                self.out_of_order_event_id = early.body()["event_id"]
            receipt = self.server.receive(batch, at)
            self.verdicts.update(receipt.values())
            device.queue.apply_receipt(receipt)


def _swap_last_two(batch_text: str) -> tuple[str, SignedEvent]:
    """Swap the last two events of a batch; also return the one that now comes early."""
    batch = json.loads(batch_text)
    batch["events"][-2:] = reversed(batch["events"][-2:])
    text = json.dumps(batch, ensure_ascii=False)
    return text, parse_batch(text)[-2]


def tamper_with_inspection(db: sqlite3.Connection) -> tuple[int, str]:
    """Turn a failed inspection of a pump still in service into a pass.

    The append-only trigger is no obstacle: whoever owns the schema can drop it and put
    it back afterwards. Returns the row's ingest_seq and part.
    """
    ingest_seq, part_id = db.execute(
        "SELECT ingest_seq, part_id FROM lifecycle_events WHERE event_type = 'INSPECT'"
        " AND canonical_body LIKE '%\"result\":\"WORN\"%' AND part_id LIKE 'HP-%'"
        " AND part_id IN (SELECT part_id FROM part_current_state WHERE status = 'INSTALLED')"
        " ORDER BY ingest_seq LIMIT 1"
    ).fetchone()
    (trigger,) = db.execute(
        "SELECT sql FROM sqlite_master WHERE name = 'lifecycle_events_no_update'"
    ).fetchone()
    with db:
        db.execute("DROP TRIGGER lifecycle_events_no_update")
        db.execute(
            "UPDATE lifecycle_events SET canonical_body ="
            " replace(canonical_body, '\"result\":\"WORN\"', '\"result\":\"OK\"')"
            " WHERE ingest_seq = ?",
            (ingest_seq,),
        )
        db.execute(trigger)
    return ingest_seq, part_id


def run_simulation(out_dir: str | Path, seed: int = 7, tamper: bool = True) -> SimulationSummary:
    """Generate the data set in ``out_dir``, which must not already contain one."""
    out = Path(out_dir)
    database, ledger_file = out / DATABASE_FILE, out / LEDGER_FILE
    for path in (database, ledger_file):
        if path.exists():
            raise FileExistsError(f"{path} already exists")
    out.mkdir(parents=True, exist_ok=True)

    db = open_database(":memory:")  # written out at the end, which is far faster
    now = START
    ledger = MockLedgerAnchor(ledger_file, clock=lambda: now)
    fleet = _Fleet(Server(db), seed)
    batch_count = 0
    units = [machine.unit for machine in fleet.machines if machine.unit is not None]
    for visit_number in range(1, VISIT_COUNT + 1):
        day = START + visit_number * VISIT_INTERVAL
        fleet.work_in_shop(day)
        for number, machine in enumerate(fleet.machines):
            mistype = visit_number == 30 and machine.machine_id == "EX-05"
            fleet.visit(machine, day + number % MACHINES_PER_TABLET * VISIT_SLOT, mistype)
        if visit_number % UNIT_INTERVAL == 0:
            fleet.report_meters(day)

        now = day + timedelta(hours=13)
        is_last = visit_number == VISIT_COUNT
        for tablet in fleet.tablets:
            if is_last or fleet.rng.random() < 0.6:  # otherwise out of coverage today
                fleet.sync(tablet, now, may_swap=visit_number > 10)
        for device in (fleet.workshop, fleet.inspector, *units):
            fleet.sync(device, now)
        if visit_number % 2 == 0 and not is_last:
            batch_count += len(anchor_new_events(db, ledger, now))

    fleet.server.rebuild_current_state()
    tampered = tamper_with_inspection(db) if tamper else (None, None)
    (event_count,) = db.execute("SELECT count(*) FROM lifecycle_events").fetchone()
    db.execute("VACUUM INTO ?", (str(database),))
    db.close()
    return SimulationSummary(
        database=database,
        ledger=ledger_file,
        event_count=event_count,
        batch_count=batch_count,
        verdicts=fleet.verdicts,
        out_of_order_event_id=fleet.out_of_order_event_id or "",
        tampered_ingest_seq=tampered[0],
        tampered_part_id=tampered[1],
    )


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Generate synthetic maintenance data.")
    parser.add_argument("--out", type=Path, default=Path("demo"), help="folder to create")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--clean", action="store_true", help="leave out the tampered record")
    args = parser.parse_args(argv)
    try:
        summary = run_simulation(args.out, args.seed, tamper=not args.clean)
    except FileExistsError as exc:
        print(f"error: {exc}; choose another --out folder or delete it first", file=sys.stderr)
        return 2

    verdicts = ", ".join(f"{name} {count}" for name, count in sorted(summary.verdicts.items()))
    print(f"Wrote {summary.event_count} events from {MACHINE_COUNT} excavators to {args.out}")
    print(f"  anchored batches   {summary.batch_count}")
    print(f"  upload verdicts    {verdicts}")
    print(f"  out of order       event {summary.out_of_order_event_id[:8]} came early, was")
    print("                     refused with SEQ_GAP, and accepted on the next upload")
    if summary.tampered_ingest_seq is not None:
        print(f"  tampered           record {summary.tampered_ingest_seq}, an inspection of")
        print(f"                     {summary.tampered_part_id}: WORN became OK")
    print(f"\nNext: python src/verify.py {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
