"""Anchoring: publish a small commitment to the log somewhere its operator cannot edit.

A hash chain only shows that the log agrees with itself. Whoever controls both the
database and the device keys could rewrite everything consistently, or cut off the
newest events. An anchor fixes what the log contained at a given time, outside their
reach.

Each anchor carries two roots. One covers the events themselves. The other covers the
part index, which holds one hash over all events about each part. With it, one part's
history can be shown to be complete without showing anyone else's.

Only those two roots and two counters leave the building: no part numbers, names or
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

from crypto_log import GENESIS_HASH, canonical_json, format_utc, merkle_proof, merkle_root

_PART_HEAD_TAG = b"equipment-genealogy/part-head/v1\x00"
_PART_ENTRY_TAG = b"equipment-genealogy/part-entry/v1\x00"


@dataclass(frozen=True)
class Commitment:
    """What is published about a batch of ``leaf_count`` consecutive events.

    ``merkle_root`` covers the events of this batch. ``parts_root`` is the root of the
    part index over the whole log, up to and including this batch.
    """

    first_ingest_seq: int
    leaf_count: int
    merkle_root: str
    parts_root: str

    @property
    def last_ingest_seq(self) -> int:
        """The last event the batch covers."""
        return self.first_ingest_seq + self.leaf_count - 1


@dataclass(frozen=True)
class AnchorRecord:
    """A commitment as confirmed by the ledger, with the ledger's own timestamp."""

    commitment: Commitment
    tx_ref: str
    anchored_at: str


class PartIndex:
    """For every part, a running hash over the events that name it.

    Whoever holds all events of one part can recompute that part's entry. If an event is
    left out, altered or moved, the entry no longer matches the published root.
    """

    def __init__(self) -> None:
        """Start with an empty log."""
        self._heads: dict[str, str] = {}

    def add(self, part_id: str | None, event_hash: str) -> None:
        """Take in the next event of the log. Events that name no part are ignored."""
        if part_id is None:
            return
        head = self._heads.get(part_id, GENESIS_HASH)
        link = _PART_HEAD_TAG + bytes.fromhex(head) + bytes.fromhex(event_hash)
        self._heads[part_id] = hashlib.sha256(link).hexdigest()

    def leaf(self, part_id: str) -> bytes:
        """Return the Merkle leaf of one part's entry."""
        text = canonical_json([part_id, self._heads.get(part_id, GENESIS_HASH)])
        return hashlib.sha256(_PART_ENTRY_TAG + text.encode("utf-8")).digest()

    def root(self) -> str:
        """Return the root over all entries, ordered by part id."""
        return merkle_root(self._leaves()) if self._heads else GENESIS_HASH

    def prove(self, part_id: str) -> tuple[int, int, list[str]]:
        """Return the entry's position, the number of entries, and the Merkle proof."""
        position = sorted(self._heads).index(part_id)
        return position, len(self._heads), merkle_proof(self._leaves(), position)

    def _leaves(self) -> list[bytes]:
        return [self.leaf(part_id) for part_id in sorted(self._heads)]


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
        index = PartIndex()  # rebuilt from the start; a large log would keep it
        new = []
        for ingest_seq, event_hash, part_id in db.execute(
            "SELECT ingest_seq, event_hash, part_id FROM lifecycle_events ORDER BY ingest_seq"
        ):
            index.add(part_id, event_hash)
            if ingest_seq > last_covered:
                new.append((ingest_seq, bytes.fromhex(event_hash)))
        if new:
            root = merkle_root([event_hash for _, event_hash in new])
            db.execute(
                "INSERT INTO anchor_batches (batch_id, first_ingest_seq, last_ingest_seq,"
                " leaf_count, merkle_root, parts_root, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    batch_id + 1,
                    new[0][0],
                    new[-1][0],
                    len(new),
                    root,
                    index.root(),
                    format_utc(now),
                ),
            )

    confirmed = []
    unconfirmed = db.execute(
        "SELECT batch_id, first_ingest_seq, leaf_count, merkle_root, parts_root"
        " FROM anchor_batches WHERE ledger_tx_ref IS NULL ORDER BY batch_id"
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
