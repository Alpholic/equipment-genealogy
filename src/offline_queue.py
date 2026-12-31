"""Device-side queue: record signed events offline, upload them when there is a network.

Each event is in one of three states:

    PENDING_SYNC   recorded on the device, not yet acknowledged by the server
    SYNCED         the server confirmed that it holds this exact event
    QUARANTINED    the server refused the event, so a person has to look at it

Delivery is at-least-once. Exporting a batch changes nothing, so if the connection
drops before the receipt arrives, the same events are simply sent again and the
server answers DUPLICATE.

Rows are never deleted, and only their sync state can change. The newest row is also
the head of the device's hash chain, so storing an event and moving the head is a
single INSERT that a crash cannot split.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from enum import StrEnum
from pathlib import Path

from crypto_log import ChainHead, SignedEvent, Verdict

BATCH_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS queued_events (
    monotonic_seq      INTEGER PRIMARY KEY,
    device_id          TEXT NOT NULL,
    event_id           TEXT NOT NULL UNIQUE,
    event_hash         TEXT NOT NULL UNIQUE,
    signature          TEXT NOT NULL,
    canonical_body     TEXT NOT NULL,
    state              TEXT NOT NULL DEFAULT 'PENDING_SYNC'
                       CHECK (state IN ('PENDING_SYNC', 'SYNCED', 'QUARANTINED')),
    quarantine_reason  TEXT,
    CHECK ((state = 'QUARANTINED') = (quarantine_reason IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS queued_events_state_idx
    ON queued_events (state, monotonic_seq);

CREATE TRIGGER IF NOT EXISTS queued_events_content_is_fixed
    BEFORE UPDATE OF monotonic_seq, device_id, event_id, event_hash, signature,
                     canonical_body ON queued_events
BEGIN SELECT RAISE(ABORT, 'recorded events cannot be changed'); END;

CREATE TRIGGER IF NOT EXISTS queued_events_no_delete
    BEFORE DELETE ON queued_events
BEGIN SELECT RAISE(ABORT, 'recorded events cannot be deleted'); END;
"""


class SyncState(StrEnum):
    """Where an event stands between the device and the server."""

    PENDING_SYNC = "PENDING_SYNC"
    SYNCED = "SYNCED"
    QUARANTINED = "QUARANTINED"


class OfflineQueue:
    """The event queue of one device, stored in one SQLite file."""

    def __init__(self, path: str | Path, device_id: str) -> None:
        """Open or create the queue. A file belongs to the device that first used it."""
        self.device_id = device_id
        # isolation_level=None: transactions are opened explicitly in _transaction().
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.executescript(_SCHEMA)
        owner = self._db.execute("SELECT device_id FROM queued_events LIMIT 1").fetchone()
        if owner is not None and owner[0] != device_id:
            self._db.close()
            raise ValueError(f"this queue belongs to device {owner[0]!r}, not {device_id!r}")

    def close(self) -> None:
        """Close the database file."""
        self._db.close()

    def __enter__(self) -> OfflineQueue:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # ------------------------------------------------------------------- recording

    def head(self) -> ChainHead:
        """Return the end of the device's chain, whatever the sync state of its events."""
        row = self._db.execute(
            "SELECT monotonic_seq, event_hash FROM queued_events"
            " ORDER BY monotonic_seq DESC LIMIT 1"
        ).fetchone()
        return ChainHead(self.device_id, *row) if row else ChainHead(self.device_id)

    def record(self, sign: Callable[[ChainHead], tuple[SignedEvent, ChainHead]]) -> SignedEvent:
        """Sign one event and store it as PENDING_SYNC, in a single transaction.

        ``sign`` receives the current head and returns what ``sign_event`` returns::

            queue.record(lambda head: sign_event(key, head, event_type=..., ...))

        The queue is locked while ``sign`` runs, so two processes sharing the file
        cannot sign different events for the same slot. If anything fails, nothing is
        stored and the head does not move.
        """
        with self._transaction():
            head = self.head()
            event, _ = sign(head)
            body = event.body()
            if (body["device_id"], body["monotonic_seq"], body["prev_hash"]) != (
                self.device_id,
                head.monotonic_seq + 1,
                head.event_hash,
            ):
                raise ValueError("the signed event does not extend this queue's chain")
            self._db.execute(
                "INSERT INTO queued_events (monotonic_seq, device_id, event_id, event_hash,"
                " signature, canonical_body) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    body["monotonic_seq"],
                    self.device_id,
                    body["event_id"],
                    event.event_hash,
                    event.signature,
                    event.canonical_body,
                ),
            )
        return event

    # --------------------------------------------------------------------- syncing

    def export_batch(self, limit: int = 100) -> str | None:
        """Return the oldest pending events as JSON, or None if there is nothing to send.

        Events recorded after a quarantined one are held back: the server would only
        answer SEQ_GAP until the quarantined event is dealt with. They stay safely on
        the device and remain PENDING_SYNC.
        """
        if limit < 1:
            raise ValueError("limit must be at least 1")
        rows = self._db.execute(
            "SELECT canonical_body, event_hash, signature FROM queued_events AS pending"
            " WHERE state = 'PENDING_SYNC' AND NOT EXISTS ("
            "     SELECT 1 FROM queued_events AS blocked"
            "     WHERE blocked.state = 'QUARANTINED'"
            "     AND blocked.monotonic_seq < pending.monotonic_seq)"
            " ORDER BY monotonic_seq LIMIT ?",
            (limit,),
        ).fetchall()
        if not rows:
            return None
        events = [
            {"canonical_body": body, "event_hash": event_hash, "signature": signature}
            for body, event_hash, signature in rows
        ]
        return json.dumps({"batch_version": BATCH_VERSION, "events": events}, ensure_ascii=False)

    def apply_receipt(self, receipt: Mapping[str, str]) -> None:
        """Update sync states from the server's answer, a map of event_hash to Verdict.

        OK and DUPLICATE both mean the server holds the event, so it becomes SYNCED.
        SEQ_GAP leaves it pending, because the missing events may still arrive. Any
        other verdict quarantines it, unless it was already SYNCED: a stale or repeated
        receipt cannot undo a confirmation.

        Receipts use the hash because that names the exact content. If an event is
        altered and re-hashed on the way, the server reports a hash this queue never
        sent; it is ignored, and the genuine event stays pending and is sent again.
        The receipt is applied as a whole or, if a verdict is unknown, not at all.
        """
        with self._transaction():
            for event_hash, value in receipt.items():
                verdict = Verdict(value)
                if verdict in (Verdict.OK, Verdict.DUPLICATE):
                    self._db.execute(
                        "UPDATE queued_events SET state = 'SYNCED', quarantine_reason = NULL"
                        " WHERE event_hash = ?",
                        (event_hash,),
                    )
                elif verdict is not Verdict.SEQ_GAP:
                    self._db.execute(
                        "UPDATE queued_events SET state = 'QUARANTINED', quarantine_reason = ?"
                        " WHERE event_hash = ? AND state = 'PENDING_SYNC'",
                        (str(verdict), event_hash),
                    )

    # ------------------------------------------------------------------ inspection

    def counts(self) -> dict[SyncState, int]:
        """Return how many events are in each state."""
        found = dict(self._db.execute("SELECT state, count(*) FROM queued_events GROUP BY state"))
        return {state: found.get(state, 0) for state in SyncState}

    def quarantined(self) -> list[tuple[SignedEvent, Verdict]]:
        """Return the refused events with the server's reason, oldest first."""
        rows = self._db.execute(
            "SELECT canonical_body, event_hash, signature, quarantine_reason"
            " FROM queued_events WHERE state = 'QUARANTINED' ORDER BY monotonic_seq"
        )
        return [(SignedEvent(*row[:3]), Verdict(row[3])) for row in rows]

    def requeue(self, event_hash: str) -> None:
        """Make a quarantined event pending again, once its cause has been fixed.

        This helps when the event itself is sound: its key or its part was not registered
        yet (UNKNOWN_KEY, UNKNOWN_REFERENCE), or it was damaged on the way (MALFORMED,
        HASH_MISMATCH, BAD_SIGNATURE). It cannot repair SEQ_REUSED, BROKEN_LINK or
        ID_CONFLICT. There the device's chain has really diverged from the server's, and
        the device has to be enrolled again under a new device_id.
        """
        with self._transaction():
            changed = self._db.execute(
                "UPDATE queued_events SET state = 'PENDING_SYNC', quarantine_reason = NULL"
                " WHERE event_hash = ? AND state = 'QUARANTINED'",
                (event_hash,),
            ).rowcount
            if changed == 0:
                raise KeyError(f"no quarantined event has hash {event_hash}")

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        """Take the write lock, then commit on success or roll back on any error."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")


def parse_batch(text: str) -> list[SignedEvent]:
    """Read an exported batch on the server side; raise ValueError if it is not one.

    Only the envelope is checked. The events are still untrusted, and each must go
    through ``crypto_log.admit_event`` before it is stored.
    """
    try:
        batch = json.loads(text)
        if batch["batch_version"] != BATCH_VERSION:
            raise ValueError(f"unsupported batch version {batch['batch_version']!r}")
        events = [
            SignedEvent(item["canonical_body"], item["event_hash"], item["signature"])
            for item in batch["events"]
        ]
    except (KeyError, TypeError, RecursionError) as exc:
        raise ValueError("not an event batch") from exc
    for event in events:
        if not all(
            isinstance(field, str)
            for field in (event.canonical_body, event.event_hash, event.signature)
        ):
            raise ValueError("event fields must be strings")
    return events
