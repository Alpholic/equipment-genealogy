"""End-to-end tests: sign offline, sync, anchor, tamper, verify, estimate.

Most tests use ``SmallLog``, a single pump on a single excavator. The full synthetic
fleet is generated only for the tests at the end of the file.
"""

from __future__ import annotations

import json
import random
import re
import sqlite3
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import anchor
import attacks
import dashboard
import life_model
import passport
import sim
import verify
from anchor import LedgerError, MockLedgerAnchor, PartIndex, anchor_new_events
from crypto_log import (
    ChainHead,
    EventType,
    MalformedEventError,
    SignedEvent,
    Verdict,
    audit_log,
    canonical_json,
    hash_body,
    key_id_for,
    merkle_proof,
    merkle_root,
    sign_event,
    verify_event,
    verify_merkle_proof,
)
from life_model import ModelParameters, Part, PartStatus, build_timeline, replay_part
from offline_queue import OfflineQueue, SyncState

START = datetime(2025, 1, 6, 8, tzinfo=timezone.utc)
PUMP = Part("PUMP-1", "HYDRAULIC_PUMP", 10_000)


class SmallLog:
    """A server, a ledger and one tablet, with helpers to work and to cheat."""

    def __init__(self, folder: Path) -> None:
        self.now = START
        self.rng = random.Random(2)
        self.db = sim.open_database(":memory:")
        self.server = sim.Server(self.db)
        self.ledger = MockLedgerAnchor(folder / "ledger.jsonl", clock=lambda: self.now)
        self.key = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
        self.tablet = sim.Device(
            "TAB-1",
            "tech-1",
            self.key,
            OfflineQueue(":memory:", "TAB-1"),
            timedelta(0),
            random.Random(1),
        )
        self.server.register_device("TAB-1", self.key.public_key(), START)
        with self.db:
            for number in (1, 2):
                self.db.execute(
                    "INSERT INTO machines VALUES (?, 'Example', 'X', ?, '2025-01-01T00:00:00Z')",
                    (f"EX-{number}", f"S{number}"),
                )
        self.add_part("PUMP-1", "S-1")

    def add_part(self, part_id: str, serial_no: str) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO parts VALUES"
                " (?, 'SERIALIZED', 'HYDRAULIC_PUMP', 'Example', 'HP', ?, NULL, 10000)",
                (part_id, serial_no),
            )

    def record(
        self,
        event_type: EventType,
        meter: int | None = None,
        machine: str | None = "EX-1",
        part: str | None = "PUMP-1",
        days: int = 30,
        corrects: SignedEvent | None = None,
        **payload: object,
    ) -> SignedEvent:
        """Record an event on the tablet, ``days`` after the previous one."""
        self.now += timedelta(days=days)
        if meter is not None:
            payload["meter_hours"] = meter
        return self.tablet.record(
            self.now,
            event_type,
            part_id=part,
            machine_id=machine,
            corrects_event_id=corrects.body()["event_id"] if corrects else None,
            payload=payload,
        )

    def add_device(self, device_id: str, actor: str, machine: str | None = None) -> sim.Device:
        """Register another device. One that names a machine is a unit built into it."""
        key = Ed25519PrivateKey.from_private_bytes(self.rng.randbytes(32))
        self.server.register_device(device_id, key.public_key(), START, machine)
        queue = OfflineQueue(":memory:", device_id)
        return sim.Device(device_id, actor, key, queue, timedelta(0), self.rng)

    def confirm(self, target: SignedEvent, by: sim.Device) -> SignedEvent:
        """Let another device vouch for an event."""
        body = target.body()
        return by.record(
            self.now,
            EventType.CONFIRM,
            part_id=body["part_id"],
            machine_id=body["machine_id"],
            payload={"confirms_event_hash": target.event_hash},
        )

    def read_meter(self, meter: int, machine: str = "EX-1", days: int = 30) -> SignedEvent:
        return self.record(EventType.METER_READING, meter, machine, part=None, days=days)

    def sync(self, device: sim.Device | None = None) -> list[str]:
        """Upload one batch, from the tablet by default; return the verdicts in order."""
        device = device or self.tablet
        batch = device.queue.export_batch()
        assert batch is not None
        receipt = self.server.receive(batch, self.now)
        device.queue.apply_receipt(receipt)
        return list(receipt.values())

    def anchor(self) -> None:
        anchor_new_events(self.db, self.ledger, self.now)

    def stored(self) -> list[SignedEvent]:
        return [item.event for item in verify.load_events(self.db)]

    def check(self) -> verify.IntegrityReport:
        return verify.check_integrity(self.db, verify.load_events(self.db), self.ledger)

    def cheat(self, sql: str, values: tuple = ()) -> None:
        """Change the log the way a database owner could: triggers and checks off."""
        self.db.execute("PRAGMA foreign_keys = OFF")
        for operation in ("update", "delete"):
            self.db.execute(f"DROP TRIGGER IF EXISTS lifecycle_events_no_{operation}")
        self.db.execute(sql, values)
        self.db.commit()

    def history(self, parameters: ModelParameters | None = None) -> life_model.PartHistory:
        timeline = build_timeline(self.stored(), verify.load_units(self.db))
        return replay_part(PUMP, timeline, parameters or ModelParameters())


@pytest.fixture
def log(tmp_path: Path) -> SmallLog:
    """An empty log."""
    return SmallLog(tmp_path)


@pytest.fixture
def anchored(log: SmallLog) -> SmallLog:
    """Six events, synced and anchored. Record 4 is a failed inspection."""
    log.record(EventType.INSTALL, 0, position="MAIN_PUMP")
    log.read_meter(300)
    log.read_meter(600)
    log.record(EventType.INSPECT, 900, result="WORN")
    log.read_meter(1200)
    log.read_meter(1500)
    assert log.sync() == ["OK"] * 6
    log.anchor()
    return log


# -------------------------------------------------------------------- building blocks


def test_canonical_json_has_one_form() -> None:
    assert canonical_json({"b": [1, None, True], "a": "ş\n"}) == '{"a":"ş\\n","b":[1,null,true]}'


@pytest.mark.parametrize(
    "value", [1.5, float("nan"), 2**53, {"ş": 1}, {1: 2}, "\ud800", "a\x00", b"x"]
)
def test_canonical_json_refuses_ambiguous_values(value: object) -> None:
    with pytest.raises(MalformedEventError):
        canonical_json({"value": [value]} if not isinstance(value, dict) else value)


def test_merkle_root_matches_certificate_transparency_vectors() -> None:
    leaves = [bytes.fromhex(text) for text in ("", "00", "10", "2021", "3031")]
    assert merkle_root(leaves[:1]).startswith("6e340b9cffb37a98")
    assert merkle_root(leaves[:3]).startswith("aeb6bcfe274b70a1")
    assert merkle_root(leaves[:5]).startswith("4e3bbb1f7b478dcf")


@pytest.mark.parametrize("size", range(1, 18))
def test_merkle_proof_holds_only_for_its_own_leaf_and_position(size: int) -> None:
    leaves = [bytes([number]) for number in range(size)]
    root = merkle_root(leaves)
    for index, leaf in enumerate(leaves):
        proof = merkle_proof(leaves, index)
        accepted = [i for i in range(size) if verify_merkle_proof(leaf, i, size, proof, root)]
        assert accepted == [index]
        assert not verify_merkle_proof(b"other", index, size, proof, root)


def test_enums_match_the_schema() -> None:
    schema = (Path(sim.__file__).with_name("schema.sql")).read_text(encoding="utf-8")
    for column, enum in (("event_type", EventType), ("status", PartStatus)):
        allowed = re.search(rf"CHECK \({column} IN \((.*?)\)\)", schema, re.DOTALL)
        assert allowed and set(re.findall(r"'(\w+)'", allowed[1])) == {str(item) for item in enum}


def test_a_device_cannot_sign_for_another() -> None:
    key = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    keys = {("TAB-1", key_id_for(key.public_key())): key.public_key()}
    event, _ = sign_event(
        key,
        ChainHead("TAB-2"),
        event_type=EventType.INSPECT,
        occurred_at=START,
        actor_id="tech-1",
        part_id="PUMP-1",
    )
    assert verify_event(event, keys) is Verdict.UNKNOWN_KEY


# ------------------------------------------------------------------- tamper detection


def test_untouched_log_is_intact(anchored: SmallLog) -> None:
    report = anchored.check()
    assert report.is_intact
    assert report.proven == {1, 2, 3, 4, 5, 6}


def test_edited_text_is_found_and_localised(anchored: SmallLog) -> None:
    anchored.cheat(
        "UPDATE lifecycle_events SET canonical_body = replace(canonical_body, 'WORN', 'OK')"
        " WHERE ingest_seq = 4"
    )
    report = anchored.check()
    assert report.faulty == {4}
    assert report.proven == {1, 2, 3, 5, 6}
    assert any("record 4" in line and "HASH_MISMATCH" in line for line in report.failures)


def test_recomputing_the_hash_does_not_help(anchored: SmallLog) -> None:
    text = anchored.stored()[3].canonical_body.replace("WORN", "OK")
    anchored.cheat(
        "UPDATE lifecycle_events SET canonical_body = ?, event_hash = ? WHERE ingest_seq = 4",
        (text, hash_body(text)),
    )
    report = anchored.check()
    assert any("record 4" in line and "BAD_SIGNATURE" in line for line in report.failures)
    assert any("record 5" in line and "BROKEN_LINK" in line for line in report.failures)
    assert report.proven == set()


def test_only_the_ledger_exposes_a_fully_resigned_log(anchored: SmallLog) -> None:
    """An owner who swaps the device key and re-signs everything fools the hash chain."""
    forger = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
    anchored.cheat("PRAGMA foreign_keys = OFF")  # any statement: it opens the log to changes
    attacks.forge_chain(anchored.db, "TAB-1", forger)
    forger_id = key_id_for(forger.public_key())

    assert audit_log(anchored.stored(), {("TAB-1", forger_id): forger.public_key()}) == []
    report = anchored.check()
    assert report.failures == [
        "anchored batch, records 1 to 6: stored hashes differ from the ledger,"
        " so none can be proven"
    ]


def test_deleted_record_is_found(anchored: SmallLog) -> None:
    anchored.cheat("DELETE FROM lifecycle_events WHERE ingest_seq = 4")
    failures = "\n".join(anchored.check().failures)
    assert "records 4 to 4 are missing" in failures
    assert "SEQ_GAP" in failures


def test_ledger_exposes_deletion_of_the_newest_records(anchored: SmallLog) -> None:
    anchored.cheat("DELETE FROM lifecycle_events WHERE ingest_seq > 4")
    anchored.cheat("DELETE FROM anchor_batches")
    assert anchored.check().failures == [
        "anchored batch, records 1 to 6: 2 missing, so none can be proven"
    ]


def test_deleting_unanchored_newest_records_goes_unnoticed(anchored: SmallLog) -> None:
    """A documented limit: until the next anchor, the server's word is all there is."""
    anchored.read_meter(1800)
    anchored.sync()
    assert anchored.check().unanchored == {7}
    anchored.cheat("DELETE FROM lifecycle_events WHERE ingest_seq = 7")
    assert anchored.check().is_intact


def test_edited_index_column_is_found(anchored: SmallLog) -> None:
    anchored.cheat("UPDATE lifecycle_events SET machine_id = 'EX-2' WHERE ingest_seq = 4")
    (failure,) = anchored.check().failures
    assert "columns differ from signed text: machine_id" in failure


def test_log_refuses_updates_and_deletes(anchored: SmallLog) -> None:
    for sql in ("UPDATE lifecycle_events SET actor_id = 'x'", "DELETE FROM lifecycle_events"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            anchored.db.execute(sql)


def test_revoked_key_is_refused_whatever_date_the_device_claims(anchored: SmallLog) -> None:
    with anchored.db:
        anchored.db.execute(
            "UPDATE device_keys SET revoked_at = '2025-08-01T00:00:00Z',"
            " revocation_reason = 'tablet stolen'"
        )
    assert anchored.check().is_intact  # earlier events stay valid
    anchored.read_meter(1800, days=-10)  # back-dated to before the revocation
    anchored.now = datetime(2025, 9, 1, tzinfo=timezone.utc)
    assert anchored.sync() == ["UNKNOWN_KEY"]


def test_anchoring_resumes_after_a_ledger_outage(
    log: SmallLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(*_: object) -> None:
        raise LedgerError("unreachable")

    log.record(EventType.INSTALL, 0)
    log.sync()
    with monkeypatch.context() as patch, pytest.raises(LedgerError):
        patch.setattr(log.ledger, "submit", unreachable)
        log.anchor()
    assert log.check().unanchored == {1}
    log.anchor()
    assert log.check().proven == {1}


# ----------------------------------------------------------- sequence gaps and syncing


def test_event_that_arrives_early_waits_for_the_missing_one(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    log.read_meter(300)
    batch, _ = sim._swap_last_two(log.tablet.queue.export_batch() or "")
    receipt = log.server.receive(batch, log.now)
    assert list(receipt.values()) == ["SEQ_GAP", "OK"]
    log.tablet.queue.apply_receipt(receipt)
    assert log.tablet.queue.counts()[SyncState.PENDING_SYNC] == 1
    assert log.sync() == ["OK"]
    assert log.check().is_intact


def test_cloned_device_is_quarantined(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    log.sync()
    clone = OfflineQueue(":memory:", "TAB-1")  # same key, but it has lost its history
    log.tablet.queue = clone
    log.read_meter(300)
    assert log.sync() == ["SEQ_REUSED"]
    ((_, reason),) = clone.quarantined()
    assert reason is Verdict.SEQ_REUSED


def test_uploading_twice_stores_once(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    log.read_meter(300)
    batch = log.tablet.queue.export_batch()
    assert batch is not None
    log.server.receive(batch, log.now)  # the receipt is lost on the way back
    assert log.tablet.queue.counts()[SyncState.PENDING_SYNC] == 2
    assert log.tablet.queue.export_batch() == batch
    assert log.sync() == ["DUPLICATE", "DUPLICATE"]
    assert log.tablet.queue.counts()[SyncState.SYNCED] == 2
    assert len(log.stored()) == 2


def test_quarantine_holds_back_later_events_until_resolved(log: SmallLog) -> None:
    refused = log.record(EventType.INSTALL, 0, part="PUMP-2")
    log.read_meter(300)
    assert log.sync() == ["UNKNOWN_REFERENCE", "SEQ_GAP"]
    assert log.tablet.queue.export_batch() is None

    log.add_part("PUMP-2", "S-2")
    log.tablet.queue.requeue(refused.event_hash)
    assert log.sync() == ["OK", "OK"]


def test_receipt_is_applied_whole_or_not_at_all(log: SmallLog) -> None:
    event = log.record(EventType.INSTALL, 0)
    with pytest.raises(ValueError):
        log.tablet.queue.apply_receipt({event.event_hash: "OK", "other": "NO_SUCH_VERDICT"})
    assert log.tablet.queue.counts()[SyncState.PENDING_SYNC] == 1


def test_queue_survives_restart_and_failed_signing(tmp_path: Path) -> None:
    def broken_signer(head: ChainHead) -> tuple[SignedEvent, ChainHead]:
        raise RuntimeError("battery died")

    with OfflineQueue(tmp_path / "queue.db", "TAB-1") as queue:
        device = sim.Device(
            "TAB-1",
            "tech-1",
            Ed25519PrivateKey.generate(),
            queue,
            timedelta(0),
            random.Random(1),
        )
        event = device.record(START, EventType.INSPECT, part_id="PUMP-1")
        with pytest.raises(RuntimeError):
            queue.record(broken_signer)
    with OfflineQueue(tmp_path / "queue.db", "TAB-1") as queue:
        assert queue.head() == ChainHead("TAB-1", 1, event.event_hash)
    with pytest.raises(ValueError, match="belongs to device"):
        OfflineQueue(tmp_path / "queue.db", "TAB-2")


# ------------------------------------------------------- hours, rebuilds, corrections


def test_rebuild_lowers_effective_age_but_never_to_zero(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    log.record(EventType.REMOVE, 4001, days=300)
    log.record(EventType.REBUILD, machine=None)
    log.sync()
    history = log.history()
    assert history.cumulative_hours == 4001  # the rebuild changed nothing here
    assert history.rebuild_count == 1
    assert history.confirmed_rebuild_count == 0
    assert history.effective_age_hours == 1801  # 45% of 4001, rounded up

    estimate = life_model.estimate_remaining_life(history, build_timeline(log.stored()))
    assert (
        estimate.remaining_low_hours,
        estimate.remaining_nominal_hours,
        estimate.remaining_high_hours,
    ) == (7000 - 4001, 10_000 - 1801, 12_500 - 1801), "the low end ignores the rebuild"


def test_a_rebuild_cannot_be_configured_as_good_as_new() -> None:
    with pytest.raises(ValueError):
        ModelParameters(rebuild_age_percent={"ENGINE": 0})


def test_hours_follow_the_part_across_machines(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 5000)
    log.read_meter(5400)
    log.record(EventType.REMOVE, 5500)
    log.record(EventType.INSTALL, 100, machine="EX-2")
    log.read_meter(5900, machine="EX-1")  # the old machine works on without it
    log.read_meter(350, machine="EX-2")
    log.sync()
    history = log.history()
    assert [(stint.machine_id, stint.hours) for stint in history.stints] == [
        ("EX-1", 500),
        ("EX-2", 250),
    ]
    assert history.cumulative_hours == 750


def test_estimate_metadata_identifies_its_inputs(anchored: SmallLog) -> None:
    def dataset_hash(parameters: ModelParameters) -> str:
        timeline = build_timeline(anchored.stored())
        history = replay_part(PUMP, timeline, parameters)
        return life_model.estimate_remaining_life(history, timeline, parameters).dataset_hash

    first = dataset_hash(ModelParameters())
    assert dataset_hash(ModelParameters()) == first
    assert dataset_hash(ModelParameters(high_life_percent=130)) != first
    anchored.read_meter(1800)
    anchored.sync()
    assert dataset_hash(ModelParameters()) != first


def test_correction_changes_the_reading_but_not_the_record(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    mistyped = log.read_meter(3000)
    log.record(
        EventType.CORRECTION,
        part=None,
        corrects=mistyped,
        reason="extra zero",
        replacement_payload={"meter_hours": 300},
    )
    log.sync()
    assert log.history().cumulative_hours == 300
    assert build_timeline(log.stored()).issues == ()
    assert mistyped in log.stored()
    assert log.check().is_intact


def test_correction_can_void_an_event(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    wrong = log.record(EventType.REBUILD)
    log.record(
        EventType.CORRECTION, corrects=wrong, reason="wrong part", replacement_payload=None
    )
    log.sync()
    assert log.history().rebuild_count == 0


def test_contradictions_are_reported(log: SmallLog) -> None:
    log.record(EventType.INSTALL, 0)
    log.read_meter(500, days=5)  # 500 hours in 120
    log.read_meter(400)  # backwards
    log.record(EventType.INSTALL, 10, machine="EX-2")  # never removed from EX-1
    log.sync()
    issues = "\n".join(build_timeline(log.stored()).issues + log.history().issues)
    assert "from 0 h to 500 h within 120 h" in issues
    assert "from 500 h to 400 h" in issues
    assert "fitted to EX-2 while still on EX-1" in issues


def rebuilt_pump(log: SmallLog) -> SignedEvent:
    """Run the pump for 4000 hours, rebuild it, and return the rebuild."""
    log.record(EventType.INSTALL, 0)
    log.record(EventType.REMOVE, 4000, days=300)
    rebuild = log.record(EventType.REBUILD, machine=None, work_order="WO-1")
    log.sync()
    return rebuild


def test_confirming_a_rebuild_narrows_the_range(log: SmallLog) -> None:
    rebuild = rebuilt_pump(log)
    before = log.history()
    assert (before.effective_age_hours, before.cautious_age_hours) == (1800, 4000)
    inspector = log.add_device("QA-1", "inspector")
    log.confirm(rebuild, by=inspector)
    log.sync(inspector)
    after = log.history()
    assert after.confirmed_rebuild_count == 1
    assert (after.effective_age_hours, after.cautious_age_hours) == (1800, 1800)


@pytest.mark.parametrize(
    ("device_id", "actor"), [("TAB-1", "someone else"), ("TAB-2", "tech-1")]
)
def test_nobody_can_confirm_their_own_work(log: SmallLog, device_id: str, actor: str) -> None:
    rebuild = rebuilt_pump(log)
    device = log.tablet if device_id == "TAB-1" else log.add_device(device_id, actor)
    device.actor_id = actor
    log.confirm(rebuild, by=device)
    log.sync(device)
    assert log.history().confirmed_rebuild_count == 0
    assert "same person or device" in build_timeline(log.stored()).issues[0]


def test_a_confirmation_covers_one_exact_text(log: SmallLog) -> None:
    rebuild = rebuilt_pump(log)
    inspector = log.add_device("QA-1", "inspector")
    log.confirm(rebuild, by=inspector)
    log.sync(inspector)
    log.record(
        EventType.CORRECTION,
        machine=None,
        corrects=rebuild,
        reason="wrong work order",
        replacement_payload={"work_order": "WO-2"},
    )
    log.sync()
    history = log.history()
    assert (history.rebuild_count, history.confirmed_rebuild_count) == (1, 0)


def test_only_the_machine_itself_measures_hours(log: SmallLog) -> None:
    unit = log.add_device("UNIT-1", "unit", machine="EX-1")
    stranger = log.add_device("UNIT-2", "unit", machine="EX-2")
    log.record(EventType.INSTALL, 0)
    log.sync()
    for device, meter in ((unit, 100), (stranger, 200), (unit, 400), (stranger, 500)):
        log.now += timedelta(days=30)
        device.record(
            log.now,
            EventType.METER_READING,
            machine_id="EX-1",
            payload={"meter_hours": meter},
        )
        log.sync(device)
    history = log.history()
    assert history.cumulative_hours == 500
    assert history.measured_hours == 300, "from 100 h to 400 h, by the unit in EX-1"


def test_a_signed_lie_passes_every_check(log: SmallLog) -> None:
    """Integrity is not truth: this inspection never happened, and nothing can tell."""
    log.record(EventType.INSTALL, 0)
    log.record(EventType.INSPECT, 300, result="OK", note="written in the site office")
    log.sync()
    log.anchor()
    report = log.check()
    assert report.is_intact and report.proven == {1, 2}
    assert build_timeline(log.stored()).issues == ()


# --------------------------------------------------------------- full synthetic fleet


@pytest.fixture(scope="module")
def tampered_run(tmp_path_factory: pytest.TempPathFactory) -> sim.SimulationSummary:
    return sim.run_simulation(tmp_path_factory.mktemp("tampered"))


@pytest.fixture(scope="module")
def clean_run(tmp_path_factory: pytest.TempPathFactory) -> sim.SimulationSummary:
    return sim.run_simulation(tmp_path_factory.mktemp("clean"), tamper=False)


def test_simulation_is_deterministic(
    tampered_run: sim.SimulationSummary, clean_run: sim.SimulationSummary
) -> None:
    # Tampering happens after anchoring, so both runs must have the same ledger.
    assert tampered_run.ledger.read_bytes() == clean_run.ledger.read_bytes()


def test_simulation_contains_what_it_promises(clean_run: sim.SimulationSummary) -> None:
    db = sqlite3.connect(clean_run.database)
    assert db.execute("SELECT count(*) FROM machines").fetchone() == (12,)
    used = {row[0] for row in db.execute("SELECT DISTINCT event_type FROM lifecycle_events")}
    db.close()
    assert used == set(EventType)
    assert clean_run.verdicts == {"OK": clean_run.event_count, "SEQ_GAP": 1}


def test_verifier_accepts_the_clean_fleet(
    clean_run: sim.SimulationSummary, capsys: pytest.CaptureFixture[str]
) -> None:
    assert verify.main([str(clean_run.database.parent)]) == 0
    output = capsys.readouterr().out
    assert "FAIL" not in output
    assert "WARN" not in output
    assert "RESULT  INTACT" in output


def test_verifier_finds_the_tampered_record(
    tampered_run: sim.SimulationSummary, capsys: pytest.CaptureFixture[str]
) -> None:
    assert verify.main([str(tampered_run.database.parent)]) == 1
    output = capsys.readouterr().out
    assert f"record {tampered_run.tampered_ingest_seq} (" in output
    assert "Unreliable events  1\n" in output
    assert f"PART PASSPORT  {tampered_run.tampered_part_id}" in output
    assert "RESULT  NOT INTACT" in output


# ---------------------------------------------------------------------- passport


def test_verifier_catches_a_part_index_that_leaves_an_event_out(
    log: SmallLog, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one lie a passport cannot expose by itself: the index was false from the start."""
    log.record(EventType.INSTALL, 0)
    hidden = log.record(EventType.INSPECT, 300, result="WORN")

    class CrookedIndex(PartIndex):
        def add(self, part_id: str | None, event_hash: str) -> None:
            if event_hash != hidden.event_hash:
                super().add(part_id, event_hash)

    log.sync()
    with monkeypatch.context() as patch:
        patch.setattr(anchor, "PartIndex", CrookedIndex)
        log.anchor()
    assert log.check().failures == [
        "anchored batch, records 1 to 2: its part index does not match its events"
    ]


@pytest.fixture(scope="module")
def clean_log(clean_run: sim.SimulationSummary) -> Iterator[tuple[sqlite3.Connection, Any]]:
    """The untampered fleet, opened the way the command-line tools do it."""
    db, ledger = verify.open_log(clean_run.database.parent)
    yield db, ledger
    db.close()


def test_passport_tells_the_same_story_as_the_whole_log(clean_log: tuple) -> None:
    db, ledger = clean_log
    covered = ledger.records()[-1].commitment.last_ingest_seq
    stored = [item.event for item in verify.load_events(db) if item.ingest_seq <= covered]
    timeline = build_timeline(stored, verify.load_units(db))
    parts = {part.part_id: part for part in verify.load_parts(db)}
    for part_id in ("HP-210-0001", "FD-330-0005", "EN-400-0006"):
        text = passport.export_passport(db, ledger, part_id)
        check = passport.check_passport(text, ledger)
        assert check.is_valid
        assert check.history == replay_part(parts[part_id], timeline)
        assert check.event_count < 40, "a passport must not carry the whole log"


def test_no_passport_for_a_part_with_a_tampered_record(
    tampered_run: sim.SimulationSummary, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tampered_run.database.parent
    assert passport.main(["export", str(folder), str(tampered_run.tampered_part_id)]) == 2
    error = capsys.readouterr().err
    assert f"record {tampered_run.tampered_ingest_seq} cannot be proven" in error
    assert not list(folder.glob("*.passport.json"))


def test_no_passport_if_it_would_tell_another_story(log: SmallLog) -> None:
    """A replaced hour meter: the log counts 1000 h, the part's own events only 900 h."""
    log.record(EventType.INSTALL, 0)
    for meter in (1000, 300):
        log.read_meter(meter)
    log.record(EventType.REMOVE, 900)
    log.sync()
    log.anchor()
    assert log.history().cumulative_hours == 1000
    with pytest.raises(passport.PassportError, match="contradicts itself"):
        passport.export_passport(log.db, log.ledger, "PUMP-1")


def test_passport_from_the_command_line(
    clean_run: sim.SimulationSummary, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, ledger = tmp_path / "pump.json", tmp_path / "ledger.jsonl"
    folder = str(clean_run.database.parent)
    assert passport.main(["export", folder, "HP-210-0001", "--out", str(out)]) == 0
    lines = clean_run.ledger.read_text("utf-8").splitlines(keepends=True)

    ledger.write_text("".join(lines), encoding="utf-8")
    assert passport.main(["check", str(out), "--ledger", str(ledger)]) == 0
    assert "RESULT  VALID" in capsys.readouterr().out

    ledger.write_text("".join(lines[:-1]), encoding="utf-8")  # an anchor nobody published
    assert passport.main(["check", str(out), "--ledger", str(ledger)]) == 1
    output = capsys.readouterr().out
    assert "NOT VALID" in output
    assert "HISTORY" not in output, "an unreliable history must not be shown"


def test_damaged_passports_are_refused_without_crashing(clean_log: tuple) -> None:
    db, ledger = clean_log
    good = passport.export_passport(db, ledger, "HP-210-0001")
    rng = random.Random(3)
    values = (None, True, -1, 2**60, 1.5, "", "x", "\ud800", [], {}, [1], "00" * 32)

    def damage(node: Any) -> None:
        """Replace or delete one random field somewhere below ``node``."""
        while True:
            key = rng.choice(list(node) if isinstance(node, dict) else range(len(node)))
            if isinstance(node[key], (dict, list)) and node[key] and rng.random() < 0.8:
                node = node[key]
            elif rng.random() < 0.2:
                del node[key]
                return
            else:
                node[key] = rng.choice(values)
                return

    for _ in range(150):
        data = json.loads(good)
        damage(data)
        try:
            check = passport.check_passport(json.dumps(data), ledger)
        except passport.PassportError:
            continue
        changed = {name for name in data if data[name] != json.loads(good)[name]}
        # Nameplate, keys that are not used and the position are the seller's word.
        assert not check.is_valid or changed <= {"part", "keys", "index"}
    repeated = json.loads(good)
    repeated["events"].append(repeated["events"][-1])
    for text in ("", "[]", "{}", "null", "[" * 100_000, good[:-50], json.dumps(repeated)):
        with pytest.raises(passport.PassportError):
            passport.check_passport(text, ledger)


# ----------------------------------------------------------------------- attacks


@pytest.mark.parametrize("evidence", [False, True])
def test_which_cheats_are_noticed(evidence: bool) -> None:
    honest = attacks.signals(attacks.build_world(1, evidence))
    assert honest == (set() if evidence else {"unconfirmed rebuild 0"}), "no false alarms"
    missed = {name for name, noticed in attacks.run_trial(1, evidence).items() if not noticed}
    always_missed = {
        "records are cut off before they are anchored",
        "a false rebuild is confirmed by an accomplice",
        "the machine's latest reading is left out",
    }
    needs_evidence = {"hours are typed too low", "a rebuild is signed but never done"}
    assert missed == always_missed | (set() if evidence else needs_evidence)


# --------------------------------------------------------------------- dashboard


def read_page(folder: Path) -> tuple[str, dict[str, Any]]:
    """Write a log's dashboard; return the page and the data embedded in it."""
    assert dashboard.main([str(folder)]) == 0
    page = (folder / "dashboard.html").read_text(encoding="utf-8")
    block = re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.S)
    assert block is not None
    return page, json.loads(block[1])


def test_dashboard_shows_what_the_verifier_found(tampered_run: sim.SimulationSummary) -> None:
    _, data = read_page(tampered_run.database.parent)
    assert data["intact"] is False
    assert data["counts"]["events"] == tampered_run.event_count
    assert data["counts"]["failed"] == 1
    (finding,) = data["findings"]
    assert finding["seq"] == tampered_run.tampered_ingest_seq
    assert finding["verdicts"] == ["HASH_MISMATCH"]
    assert data["initial_part"] == tampered_run.tampered_part_id
    part = next(part for part in data["parts"] if part["id"] == tampered_run.tampered_part_id)
    failed = [event["seq"] for event in part["events"] if event["state"] == "failed"]
    assert failed == [tampered_run.tampered_ingest_seq]
    assert part["hours"] == sum(stint["hours"] for stint in part["stints"])


def test_dashboard_of_the_clean_fleet(clean_run: sim.SimulationSummary) -> None:
    page, data = read_page(clean_run.database.parent)
    assert data["intact"] is True
    assert data["findings"] == data["failures"] == data["warnings"] == []
    assert len(data["machines"]) == 12
    fitted = {(part["machine"], part["position"]) for part in data["parts"] if part["machine"]}
    assert fitted == {(m, position) for m in data["machines"] for position in data["positions"]}
    assert not re.search(r"""(?:src|href)=|url\(|fetch\(|@import""", page), "page must stand alone"


def test_dashboard_names_missing_and_contradicting_records(anchored: SmallLog) -> None:
    anchored.cheat("UPDATE lifecycle_events SET machine_id = 'EX-2' WHERE ingest_seq = 1")
    anchored.cheat("DELETE FROM lifecycle_events WHERE ingest_seq IN (3, 6)")
    data = dashboard.collect(verify.analyse(anchored.db, anchored.ledger))
    assert data["counts"]["missing"] == 2, "record 6 is known only from the ledger"
    assert {finding["seq"]: finding["verdicts"] for finding in data["findings"]} == {
        1: ["COLUMNS_DIFFER"],
        4: ["SEQ_GAP"],
    }
    assert data["findings"][0]["machine"] == "EX-1", "the signed text wins"


def test_dashboard_data_cannot_break_out_of_its_script_block() -> None:
    attack = "</script><script>alert(1)</script><!--&\u2028\ud800"
    page = dashboard.render({"detail": attack})
    assert page.count("</script>") == dashboard.TEMPLATE.read_text("utf-8").count("</script>")
    assert "alert(1)</script>" not in page
    block = re.search(r'id="data">(.*?)</script>', page, re.S)
    assert block is not None and json.loads(block[1]) == {"detail": attack}


def test_dashboard_needs_a_log(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert dashboard.main([str(tmp_path)]) == 2
    assert "run sim.py first" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())
