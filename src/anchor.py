"""Anchoring: publish a small commitment to the log somewhere its operator cannot edit.

A hash chain only shows that the log agrees with itself. Whoever controls both the
database and the device keys could rewrite everything consistently, or cut off the
newest events. An anchor fixes what the log contained at a given time, outside their
reach.

Only a Merkle root and two counters leave the building: no part numbers, names or
readings. An anchor says nothing about whether the events describe real work.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from crypto_log import GENESIS_HASH, canonical_json, format_utc, merkle_root


@dataclass(frozen=True)
class Commitment:
    """What is published: the Merkle root of ``leaf_count`` consecutive events."""

    first_ingest_seq: int
    leaf_count: int
    merkle_root: str


@dataclass(frozen=True)
class AnchorRecord:
    """A commitment as confirmed by the ledger, with the ledger's own timestamp."""

    commitment: Commitment
    tx_ref: str
    anchored_at: str


class LedgerError(RuntimeError):
    """The ledger could not be reached, or its contents are inconsistent."""


class LedgerAnchor(ABC):
    """An append-only publication channel outside the operator's control.

    A blockchain is one option. An RFC 3161 timestamping service or a public
    transparency log would fit the same two methods.
    """

    name: str

    @abstractmethod
    def submit(self, commitment: Commitment) -> AnchorRecord:
        """Publish a commitment and return the confirmed record."""

    @abstractmethod
    def records(self) -> Sequence[AnchorRecord]:
        """Return every record published for this log, oldest first.

        Verifiers start from this list, not from the database, so deleting both the
        newest events and their batch row is still noticed.
        """


class MockLedgerAnchor(LedgerAnchor):
    """A local JSON Lines file that stands in for a real ledger.

    It behaves like one but protects nothing: anyone who can edit the database can
    edit this file too. Its transaction references are chained only so that careless
    edits are noticed.
    """

    name = "mock-ledger"

    def __init__(self, path: str | Path, clock: Callable[[], datetime]) -> None:
        """Use the file at ``path``; ``clock`` plays the part of the ledger's own clock."""
        self._path = Path(path)
        self._clock = clock

    def submit(self, commitment: Commitment) -> AnchorRecord:
        """Append a commitment to the file."""
        existing = self.records()
        previous = existing[-1].tx_ref if existing else GENESIS_HASH
        anchored_at = format_utc(self._clock())
        record = AnchorRecord(
            commitment, _mock_tx_ref(previous, commitment, anchored_at), anchored_at
        )
        with self._path.open("a", encoding="utf-8", newline="\n") as file:
            file.write(canonical_json(asdict(record)) + "\n")
        return record

    def records(self) -> list[AnchorRecord]:
        """Read the file back, checking that its transaction references still chain."""
        if not self._path.exists():
            return []
        records: list[AnchorRecord] = []
        previous = GENESIS_HASH
        for number, line in enumerate(self._path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                data = json.loads(line)
                record = AnchorRecord(
                    Commitment(**data["commitment"]), data["tx_ref"], data["anchored_at"]
                )
                expected = _mock_tx_ref(previous, record.commitment, record.anchored_at)
            except (ValueError, KeyError, TypeError) as exc:
                raise LedgerError(f"mock ledger line {number} is unreadable") from exc
            if record.tx_ref != expected:
                raise LedgerError(f"mock ledger line {number} was altered")
            records.append(record)
            previous = record.tx_ref
        return records


def _mock_tx_ref(previous: str, commitment: Commitment, anchored_at: str) -> str:
    content = canonical_json([previous, asdict(commitment), anchored_at])
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def anchor_new_events(
    db: sqlite3.Connection, ledger: LedgerAnchor, now: datetime
) -> list[AnchorRecord]:
    """Anchor every stored event that no batch covers yet; return the new records.

    The batch is saved before it is submitted. If the ledger is unreachable the batch
    simply stays unconfirmed, and the next call submits it again. A crash between
    submission and confirmation can publish the same commitment twice, which is
    harmless.
    """
    with db:
        batch_id, last_covered = db.execute(
            "SELECT coalesce(max(batch_id), 0), coalesce(max(last_ingest_seq), 0)"
            " FROM anchor_batches"
        ).fetchone()
        rows = db.execute(
            "SELECT ingest_seq, event_hash FROM lifecycle_events"
            " WHERE ingest_seq > ? ORDER BY ingest_seq",
            (last_covered,),
        ).fetchall()
        if rows:
            root = merkle_root([bytes.fromhex(event_hash) for _, event_hash in rows])
            db.execute(
                "INSERT INTO anchor_batches (batch_id, first_ingest_seq, last_ingest_seq,"
                " leaf_count, merkle_root, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (batch_id + 1, rows[0][0], rows[-1][0], len(rows), root, format_utc(now)),
            )

    confirmed = []
    unconfirmed = db.execute(
        "SELECT batch_id, first_ingest_seq, leaf_count, merkle_root FROM anchor_batches"
        " WHERE ledger_tx_ref IS NULL ORDER BY batch_id"
    ).fetchall()
    for pending_id, *commitment in unconfirmed:
        record = ledger.submit(Commitment(*commitment))
        with db:
            db.execute(
                "UPDATE anchor_batches SET ledger_name = ?, ledger_tx_ref = ?, anchored_at = ?"
                " WHERE batch_id = ?",
                (ledger.name, record.tx_ref, record.anchored_at, pending_id),
            )
        confirmed.append(record)
    return confirmed
