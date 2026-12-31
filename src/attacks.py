"""Try to cheat the log, many times and in many ways, and count what gets noticed.

    python src/attacks.py

Every trial builds a small log: one pump, one year, two excavators. The same cheat is
then tried against two set-ups: one where only the technicians' tablets sign, and one
with independent evidence, meaning a unit in each machine that signs the hour meter and
an inspector who confirms rebuilds.

A cheat counts as noticed if the checks report something that they do not report for the
honest version of the same log. The rates describe these scripted cheats, not cheating
in general. Read the table for what each defence can see, and for the rows with a zero.
"""

from __future__ import annotations

import argparse
import json
import random
import sqlite3
import sys
from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from itertools import repeat

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from anchor import AnchorRecord, Commitment, LedgerAnchor, anchor_new_events
from crypto_log import (
    ChainHead,
    EventType,
    SignedEvent,
    hash_body,
    key_id_for,
    public_key_hex,
    sign_event,
)
from offline_queue import OfflineQueue
from passport import check_passport, export_passport
from sim import Device, Server, open_database
from verify import analyse

START = datetime(2025, 1, 6, 7, 0, tzinfo=timezone.utc)
VISIT_INTERVAL = timedelta(weeks=2)
VISITS = 26
SWAP_VISIT = 13  # the pump comes off EX-1, is rebuilt, and goes onto EX-2
LAST_ANCHORED_VISIT = 24
PUMP = "PUMP-1"


# --------------------------------------------------------------------- a small log


class MemoryLedger(LedgerAnchor):
    """A ledger that the cheats below cannot touch, as a real one should be."""

    name = "memory"

    def __init__(self) -> None:
        """Start empty."""
        self._records: list[AnchorRecord] = []

    def submit(self, commitment: Commitment) -> AnchorRecord:
        """Append a commitment."""
        number = len(self._records) + 1
        record = AnchorRecord(commitment, f"tx-{number}", f"record {number}")
        self._records.append(record)
        return record

    def records(self) -> list[AnchorRecord]:
        """Return all records."""
        return list(self._records)

    def until(self, count: int) -> MemoryLedger:
        """Return this ledger as it was after ``count`` records."""
        earlier = MemoryLedger()
        earlier._records = self._records[:count]
        return earlier


@dataclass
class World:
    """One finished log and the ledger it was anchored to."""

    db: sqlite3.Connection
    ledger: MemoryLedger

    def copy(self) -> World:
        """Return a copy to cheat on, with the append-only triggers out of the way."""
        db = sqlite3.connect(":memory:")
        self.db.backup(db)
        for operation in ("update", "delete"):
            db.execute(f"DROP TRIGGER lifecycle_events_no_{operation}")
        return World(db, self.ledger)


def build_world(seed: int, evidence: bool, lie: str | None = None) -> World:
    """Record one year of work, honestly or with one of the lies told by hand.

    * ``hours``: every meter reading is typed 10 to 30 percent too low.
    * ``rebuild``: the workshop signs a rebuild it never did. The inspector, who finds
      nothing to confirm, signs nothing.
    * ``collusion``: the same, but the inspector signs too.
    * ``date``: an inspection is signed weeks late and dated back.
    """
    rng = random.Random(seed)
    server, ledger = Server(open_database(":memory:")), MemoryLedger()
    with server.db:
        server.db.executemany(
            "INSERT INTO machines VALUES (?, 'Example', 'X', ?, '2025-01-01T00:00:00Z')",
            [("EX-1", "S1"), ("EX-2", "S2")],
        )
        server.db.execute(
            "INSERT INTO parts VALUES"
            " (?, 'SERIALIZED', 'HYDRAULIC_PUMP', 'Example', 'HP', 'S-1', NULL, 10000)",
            (PUMP,),
        )

    def new_device(device_id: str, machine_id: str | None = None) -> Device:
        key = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
        server.register_device(device_id, key.public_key(), START, machine_id)
        queue = OfflineQueue(":memory:", device_id)
        return Device(device_id, f"person at {device_id}", key, queue, timedelta(0), rng)

    tablet, workshop, inspector = (new_device(name) for name in ("TAB-1", "SHOP-1", "QA-1"))
    units = {machine: new_device(f"UNIT-{machine}", machine) for machine in ("EX-1", "EX-2")}
    typed_percent = rng.randint(70, 90) if lie == "hours" else 100
    meters = {"EX-1": rng.randint(0, 5000), "EX-2": rng.randint(0, 5000)}

    def work(at: datetime, kind: EventType, machine: str, part: str | None, **more: object) -> None:
        typed = meters[machine] * typed_percent // 100
        payload = {"meter_hours": typed, **more}
        tablet.record(at, kind, machine_id=machine, part_id=part, payload=payload)

    host = "EX-1"
    work(START, EventType.INSTALL, host, PUMP, position="MAIN_PUMP")
    for visit in range(1, VISITS + 1):
        day = START + visit * VISIT_INTERVAL
        for hour, machine in enumerate(meters):
            meters[machine] += rng.randint(90, 150)
            at = day + timedelta(hours=hour)
            work(at, EventType.METER_READING, machine, None)
            if evidence:
                payload = {"meter_hours": meters[machine]}
                reading = EventType.METER_READING
                units[machine].record(at, reading, machine_id=machine, payload=payload)
        if visit in (5, 18):
            claimed = day - timedelta(weeks=rng.randint(3, 8)) if lie == "date" else day
            at = claimed + timedelta(hours=2)
            work(at, EventType.INSPECT, host, PUMP, result="OK")
        if visit == SWAP_VISIT:
            work(day + timedelta(hours=2), EventType.INSPECT, host, PUMP, result="WORN")
            work(day + timedelta(hours=3), EventType.REMOVE, host, PUMP, reason="worn")
            rebuild = workshop.record(
                day + timedelta(hours=4),
                EventType.REBUILD,
                part_id=PUMP,
                payload={"work_order": f"WO-{rng.randint(1000, 9999)}"},
            )
            if evidence and lie != "rebuild":
                inspector.record(
                    day + timedelta(hours=5),
                    EventType.CONFIRM,
                    part_id=PUMP,
                    payload={"confirms_event_hash": rebuild.event_hash},
                )
            host = "EX-2"
            work(day + timedelta(hours=6), EventType.INSTALL, host, PUMP, position="MAIN_PUMP")
        now = day + timedelta(hours=8)
        for device in (tablet, workshop, inspector, *units.values()):
            batch = device.queue.export_batch()
            if batch is not None:
                device.queue.apply_receipt(server.receive(batch, now))
        if visit % 4 == 0 and visit <= LAST_ANCHORED_VISIT:
            anchor_new_events(server.db, ledger, now)
    return World(server.db, ledger)


# ----------------------------------------------------------- changing the log later


def _pick(world: World, rng: random.Random, condition: str = "1 = 1") -> tuple[int, str]:
    """Return the ingest_seq and text of a random anchored event."""
    last = world.ledger.records()[-1].commitment.last_ingest_seq
    return rng.choice(
        world.db.execute(
            "SELECT ingest_seq, canonical_body FROM lifecycle_events"
            f" WHERE ingest_seq <= ? AND {condition} ORDER BY ingest_seq",
            (last,),
        ).fetchall()
    )


def edit_text(world: World, rng: random.Random) -> None:
    """Lower a meter reading in the stored text."""
    seq, text = _pick(world, rng, "canonical_body LIKE '%meter_hours%'")
    world.db.execute(
        "UPDATE lifecycle_events SET canonical_body = ? WHERE ingest_seq = ?",
        (_with_lower_meter(text, rng), seq),
    )


def edit_text_and_hash(world: World, rng: random.Random) -> None:
    """Do the same and store a matching hash."""
    seq, text = _pick(world, rng, "canonical_body LIKE '%meter_hours%'")
    text = _with_lower_meter(text, rng)
    world.db.execute(
        "UPDATE lifecycle_events SET canonical_body = ?, event_hash = ? WHERE ingest_seq = ?",
        (text, hash_body(text), seq),
    )


def _with_lower_meter(text: str, rng: random.Random) -> str:
    body = json.loads(text)
    body["payload"]["meter_hours"] = max(0, body["payload"]["meter_hours"] - rng.randint(1, 500))
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def edit_column(world: World, rng: random.Random) -> None:
    """Change an indexed column and leave the signed text alone."""
    seq, _ = _pick(world, rng, "machine_id = 'EX-1'")
    world.db.execute(
        "UPDATE lifecycle_events SET machine_id = 'EX-2' WHERE ingest_seq = ?", (seq,)
    )


def delete_event(world: World, rng: random.Random) -> None:
    """Delete one event."""
    seq, _ = _pick(world, rng)
    world.db.execute("DELETE FROM lifecycle_events WHERE ingest_seq = ?", (seq,))


def cut_off_anchored(world: World, rng: random.Random) -> None:
    """Drop everything after some point, together with the batches that covered it."""
    batches = world.ledger.records()
    first = batches[-1].commitment.first_ingest_seq
    seq = rng.randint(first, batches[-1].commitment.last_ingest_seq)
    world.db.execute("DELETE FROM lifecycle_events WHERE ingest_seq >= ?", (seq,))
    world.db.execute("DELETE FROM anchor_batches WHERE last_ingest_seq >= ?", (seq,))


def cut_off_unanchored(world: World, rng: random.Random) -> None:
    """Drop some of the newest events before they are anchored."""
    last = world.ledger.records()[-1].commitment.last_ingest_seq
    seq = rng.randint(last + 1, _event_count(world.db))
    world.db.execute("DELETE FROM lifecycle_events WHERE ingest_seq >= ?", (seq,))


def _event_count(db: sqlite3.Connection) -> int:
    return db.execute("SELECT count(*) FROM lifecycle_events").fetchone()[0]


def forge_everything(world: World, rng: random.Random) -> None:
    """Swap the tablet's key and sign its whole chain again, with better results."""
    forge_chain(world.db, "TAB-1", Ed25519PrivateKey.from_private_bytes(rng.randbytes(32)))


def forge_chain(db: sqlite3.Connection, device_id: str, key: Ed25519PrivateKey) -> None:
    """Rewrite one device's history under a new key, turning every WORN into OK.

    The result is consistent in itself: hashes, signatures, chain and columns all match.
    """
    key_id = key_id_for(key.public_key())
    db.execute(
        "INSERT INTO device_keys (key_id, device_id, public_key) VALUES (?, ?, ?)",
        (key_id, device_id, public_key_hex(key.public_key())),
    )
    rows = db.execute(
        "SELECT ingest_seq, canonical_body, event_hash, signature FROM lifecycle_events"
        " WHERE device_id = ? ORDER BY monotonic_seq",
        (device_id,),
    ).fetchall()
    head = ChainHead(device_id)
    for seq, *stored in rows:
        body = SignedEvent(*stored).body()
        better = {"result": "OK"} if "result" in body["payload"] else {}
        event, new_head = sign_event(
            key,
            head,
            event_type=EventType(body["event_type"]),
            occurred_at=datetime.fromisoformat(body["occurred_at"]),
            actor_id=body["actor_id"],
            part_id=body["part_id"],
            machine_id=body["machine_id"],
            corrects_event_id=body["corrects_event_id"],
            payload=body["payload"] | better,
            event_id=body["event_id"],
        )
        db.execute(
            "UPDATE lifecycle_events SET canonical_body = ?, event_hash = ?, signature = ?,"
            " key_id = ?, prev_hash = ? WHERE ingest_seq = ?",
            (
                event.canonical_body,
                event.event_hash,
                event.signature,
                key_id,
                head.event_hash,
                seq,
            ),
        )
        head = new_head


# ------------------------------------------------------------- a dishonest passport


def leave_out_event(world: World, rng: random.Random) -> bool:
    """Remove one event about the pump from its passport."""
    data = json.loads(export_passport(world.db, world.ledger, PUMP))
    own = [event for event in data["events"] if f'"part_id":"{PUMP}"' in event["canonical_body"]]
    data["events"].remove(rng.choice(own))
    return not check_passport(json.dumps(data), world.ledger).is_valid


def leave_out_reading(world: World, rng: random.Random) -> bool:
    """Remove the latest meter reading of the machine that the pump is on.

    The reading is not about the pump, so the part index does not cover it. The passport
    then says that it counts hours up to an earlier date.
    """
    data = json.loads(export_passport(world.db, world.ledger, PUMP))
    del data["events"][-1]
    return not check_passport(json.dumps(data), world.ledger).is_valid


def show_old_passport(world: World, rng: random.Random) -> bool:
    """Show a passport made before the latest anchors, without saying so."""
    earlier = world.ledger.until(rng.randint(1, len(world.ledger.records()) - 1))
    known = earlier.records()[-1].commitment.last_ingest_seq
    world.db.execute("DELETE FROM anchor_batches WHERE last_ingest_seq > ?", (known,))
    old = export_passport(world.db, earlier, PUMP)
    return not check_passport(old, world.ledger).is_valid


def edit_passport(world: World, rng: random.Random) -> bool:
    """Lower a meter reading inside the passport."""
    data = json.loads(export_passport(world.db, world.ledger, PUMP))
    event = rng.choice([e for e in data["events"] if "meter_hours" in e["canonical_body"]])
    event["canonical_body"] = _with_lower_meter(event["canonical_body"], rng)
    return not check_passport(json.dumps(data), world.ledger).is_valid


# ---------------------------------------------------------------------- the contest

Tampering = Callable[[World, random.Random], None]
PassportFraud = Callable[[World, random.Random], bool]

CHANGES: dict[str, Tampering] = {
    "a record is edited": edit_text,
    "a record and its hash are edited": edit_text_and_hash,
    "a record's search column is edited": edit_column,
    "a record is deleted": delete_event,
    "anchored records are cut off the end": cut_off_anchored,
    "the whole log is signed again with a new key": forge_everything,
    "records are cut off before they are anchored": cut_off_unanchored,
}
FRAUDS: dict[str, PassportFraud] = {
    "an event is edited": edit_passport,
    "an event about the part is left out": leave_out_event,
    "an old passport is shown as current": show_old_passport,
    "the machine's latest reading is left out": leave_out_reading,
}
LIES = {
    "an inspection is dated back": "date",
    "hours are typed too low": "hours",
    "a rebuild is signed but never done": "rebuild",
    "a false rebuild is confirmed by an accomplice": "collusion",
}


def signals(world: World) -> set[str]:
    """Return everything a reader of the verifier's report would have to go on."""
    analysis = analyse(world.db, world.ledger)
    pump = analysis.histories[PUMP]
    found = set(analysis.report.failures) | set(analysis.warnings)
    unconfirmed = pump.rebuild_count - pump.confirmed_rebuild_count
    return found | {f"unconfirmed rebuild {number}" for number in range(unconfirmed)}


def run_trial(seed: int, evidence: bool) -> dict[str, bool]:
    """Try every cheat once; return which ones were noticed, by description."""
    honest = build_world(seed, evidence)
    expected = signals(honest)
    noticed = {}
    for number, (name, tamper) in enumerate(CHANGES.items()):
        world = honest.copy()
        tamper(world, random.Random(seed * 100 + number))
        noticed[name] = bool(signals(world) - expected)
    for number, (name, defraud) in enumerate(FRAUDS.items()):
        noticed[name] = defraud(honest.copy(), random.Random(seed * 100 + 50 + number))
    for name, lie in LIES.items():
        noticed[name] = bool(signals(build_world(seed, evidence, lie)) - expected)
    return noticed


def print_results(plain: Sequence[dict[str, bool]], backed: Sequence[dict[str, bool]]) -> None:
    """Print how often each cheat was noticed in the two set-ups."""
    groups = {
        "The log is changed afterwards": CHANGES,
        "The seller's passport is dishonest": FRAUDS,
        "A person signs something false": LIES,
    }
    print(f"{'NOTICED, out of ' + str(len(plain)):<50}{'tablets only':>14}{'with evidence':>15}")
    for title, names in groups.items():
        print(f"\n{title}")
        for name in names:
            counts = [sum(trial[name] for trial in trials) for trials in (plain, backed)]
            print(f"  {name:<48}{counts[0]:>14}{counts[1]:>15}")


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Cheat the log and count what is noticed.")
    parser.add_argument("--trials", type=int, default=20)
    args = parser.parse_args(argv)
    if args.trials < 1:
        parser.error("--trials must be at least 1")
    seeds = range(1, args.trials + 1)
    with ProcessPoolExecutor() as pool:
        results = [pool.map(run_trial, seeds, repeat(evidence)) for evidence in (False, True)]
        print_results(*(list(trials) for trials in results))
    print("\nEvidence: machines that sign their own hour meter, and a second person who")
    print("confirms rebuilds. Made-up data; the numbers describe these scripted cheats only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
