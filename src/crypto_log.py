"""Tamper-evident event log: canonical JSON, hash chains, signatures, Merkle proofs.

What a passing check means: the event text is the text a registered device key
signed, at that position in the device's own sequence, unchanged since then.

What it does not mean: that the maintenance took place, that the meter reading was
right, or that the named technician was holding the device. A signed false statement
verifies perfectly.

Each device keeps its own hash chain, because offline devices cannot agree on a
global order. The exact signed text (``SignedEvent.canonical_body``) is stored and
verified as is; nothing is ever re-serialised from database columns.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64

# Distinct prefixes stop a hash made for one purpose being accepted for another.
_EVENT_TAG = b"equipment-genealogy/event/v1\x00"
_SIGNATURE_TAG = b"equipment-genealogy/signature/v1\x00"

_MAX_SAFE_INT = 2**53 - 1  # largest integer every JSON implementation reads exactly
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Body fields that lifecycle_events repeats as (unsigned) columns, so it can index them.
INDEXED_FIELDS = (
    "event_id",
    "device_id",
    "key_id",
    "monotonic_seq",
    "prev_hash",
    "event_type",
    "part_id",
    "machine_id",
    "actor_id",
    "occurred_at",
    "corrects_event_id",
)

# (device_id, key_id) -> public key. Looking up both stops device A's key from
# vouching for an event that claims to come from device B. For ingest, leave revoked
# keys out; for an audit of already accepted history, include them.
KeyRing = Mapping[tuple[str, str], Ed25519PublicKey]


class EventType(StrEnum):
    """Kinds of lifecycle event. Must match the CHECK constraint in schema.sql."""

    INSTALL = "INSTALL"
    REMOVE = "REMOVE"
    INSPECT = "INSPECT"
    REPAIR = "REPAIR"
    REBUILD = "REBUILD"
    METER_READING = "METER_READING"
    RETIRE = "RETIRE"
    CORRECTION = "CORRECTION"
    CONFIRM = "CONFIRM"


class Verdict(StrEnum):
    """Outcome of checking one event."""

    OK = "OK"
    DUPLICATE = "DUPLICATE"  # exact replay of a known event: safe to ignore

    # The event itself is not acceptable.
    MALFORMED = "MALFORMED"  # not canonical JSON, or fields missing or invalid
    HASH_MISMATCH = "HASH_MISMATCH"  # the text changed after it was hashed
    UNKNOWN_KEY = "UNKNOWN_KEY"  # no trusted key for this (device_id, key_id)
    BAD_SIGNATURE = "BAD_SIGNATURE"  # the hash was not signed by that key

    # The event is authentic but does not fit the history seen so far.
    ID_CONFLICT = "ID_CONFLICT"  # event_id reused for different content
    SEQ_GAP = "SEQ_GAP"  # earlier events are missing; they may still arrive
    SEQ_REUSED = "SEQ_REUSED"  # slot already taken: cloned or restored device
    BROKEN_LINK = "BROKEN_LINK"  # prev_hash does not match the preceding event
    UNKNOWN_REFERENCE = "UNKNOWN_REFERENCE"  # names a part, machine or event not on file


class MalformedEventError(ValueError):
    """The value cannot be represented as, or is not, a valid canonical event."""


# ------------------------------------------------------------------ canonical JSON


def canonical_json(value: Any) -> str:
    """Serialise ``value`` to the one text form that may be hashed.

    Accepts a subset of JSON for which the output equals RFC 8785 (JCS): strings,
    booleans, null, integers within +/-(2**53 - 1), lists, and objects with ASCII
    keys. Floats are refused because their text form differs between languages;
    send fractional quantities as decimal strings ("10234.5"). NUL characters are
    refused because PostgreSQL cannot store them, so the event could never sync.
    """
    _require_canonicalisable(value, "$")
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )


def _require_canonicalisable(value: Any, path: str) -> None:
    """Raise MalformedEventError if ``value`` falls outside the supported subset."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if "\x00" in value:
            raise MalformedEventError(f"{path}: NUL characters are not supported")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise MalformedEventError(f"{path}: text is not valid Unicode") from exc
    elif isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise MalformedEventError(f"{path}: integer outside +/-(2**53 - 1)")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _require_canonicalisable(item, f"{path}[{index}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise MalformedEventError(f"{path}: object keys must be ASCII strings")
            _require_canonicalisable(key, f"{path} key")
            _require_canonicalisable(item, f"{path}.{key}")
    else:
        raise MalformedEventError(f"{path}: {type(value).__name__} is not supported")


def format_utc(moment: datetime) -> str:
    """Format an aware datetime as the UTC, whole-second form used in events."""
    if moment.tzinfo is None:
        raise ValueError("a timezone-aware datetime is required")
    return moment.astimezone(timezone.utc).strftime(_TIME_FORMAT)


# ------------------------------------------------------------------- signed events


@dataclass(frozen=True)
class SignedEvent:
    """An event as it travels and is stored. ``canonical_body`` is authoritative."""

    canonical_body: str
    event_hash: str
    signature: str

    def body(self) -> dict[str, Any]:
        """Parse and validate the signed text; raise MalformedEventError if invalid."""
        return _parse_body(self.canonical_body)


@dataclass(frozen=True)
class ChainHead:
    """The last event of one device's chain. The defaults describe an empty chain."""

    device_id: str
    monotonic_seq: int = 0
    event_hash: str = GENESIS_HASH


def public_key_hex(public_key: Ed25519PublicKey) -> str:
    """Return the raw 32-byte public key as hex."""
    return public_key.public_bytes_raw().hex()


def key_id_for(public_key: Ed25519PublicKey) -> str:
    """Return a key's identifier: the SHA-256 fingerprint of its raw bytes."""
    return hashlib.sha256(public_key.public_bytes_raw()).hexdigest()


def hash_body(canonical_body: str) -> str:
    """Return the event hash of an already canonical body."""
    return hashlib.sha256(_EVENT_TAG + canonical_body.encode("utf-8")).hexdigest()


def sign_event(
    private_key: Ed25519PrivateKey,
    head: ChainHead,
    *,
    event_type: EventType,
    occurred_at: datetime,
    actor_id: str,
    part_id: str | None = None,
    machine_id: str | None = None,
    corrects_event_id: str | None = None,
    payload: Mapping[str, Any] | None = None,
    event_id: str | None = None,
) -> tuple[SignedEvent, ChainHead]:
    """Append one event to a device's chain; return it with the new chain head.

    The caller must save the event and the new head in one transaction. Losing the
    head after a crash would lead the device to sign a second event for the same
    slot, which the server reports as SEQ_REUSED.

    ``event_id`` doubles as the idempotency key. It defaults to a random UUID; pass
    one explicitly for reproducible data.
    """
    body = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id if event_id is not None else str(uuid.uuid4()),
        "device_id": head.device_id,
        "key_id": key_id_for(private_key.public_key()),
        "monotonic_seq": head.monotonic_seq + 1,
        "prev_hash": head.event_hash,
        "event_type": str(event_type),
        "part_id": part_id,
        "machine_id": machine_id,
        "actor_id": actor_id,
        "occurred_at": format_utc(occurred_at),
        "corrects_event_id": corrects_event_id,
        "payload": dict(payload or {}),
    }
    canonical_body = canonical_json(body)
    _parse_body(canonical_body)  # never sign what a verifier would refuse
    event_hash = hash_body(canonical_body)
    signature = private_key.sign(_SIGNATURE_TAG + bytes.fromhex(event_hash)).hex()
    return (
        SignedEvent(canonical_body, event_hash, signature),
        ChainHead(head.device_id, head.monotonic_seq + 1, event_hash),
    )


def _parse_body(canonical_body: str) -> dict[str, Any]:
    """Parse signed text, insisting on canonical form and well-typed fields."""
    try:
        body = json.loads(canonical_body)
        # Rejects duplicate keys, floats and stray whitespace, any of which could
        # make two parsers read the same signed text differently.
        is_canonical = canonical_json(body) == canonical_body
    except MalformedEventError:
        raise
    except (ValueError, RecursionError) as exc:
        raise MalformedEventError("body is not parseable JSON") from exc
    if not is_canonical:
        raise MalformedEventError("body is not in canonical form")
    if not isinstance(body, dict) or body.keys() != _FIELD_CHECKS.keys():
        raise MalformedEventError("body does not have exactly the expected fields")
    for name, is_valid in _FIELD_CHECKS.items():
        if not is_valid(body[name]):
            raise MalformedEventError(f"invalid value for {name}")

    if body["part_id"] is None and body["machine_id"] is None:
        raise MalformedEventError("an event must name a part or a machine")
    if body["event_type"] in (EventType.INSTALL, EventType.REMOVE) and (
        body["part_id"] is None or body["machine_id"] is None
    ):
        raise MalformedEventError("INSTALL and REMOVE need both a part and a machine")
    is_correction = body["event_type"] == EventType.CORRECTION
    if is_correction != (body["corrects_event_id"] is not None):
        raise MalformedEventError("corrects_event_id belongs to CORRECTION events only")
    if body["corrects_event_id"] == body["event_id"]:
        raise MalformedEventError("an event cannot correct itself")
    return body


def _is_text(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _is_text_or_null(value: Any) -> bool:
    return value is None or _is_text(value)


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= set("0123456789abcdef")


def _is_uuid(value: Any) -> bool:
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _is_utc_time(value: Any) -> bool:
    try:
        return datetime.strptime(value, _TIME_FORMAT).strftime(_TIME_FORMAT) == value
    except (TypeError, ValueError):
        return False


_FIELD_CHECKS = {
    "schema_version": lambda v: _is_positive_int(v) and v == SCHEMA_VERSION,
    "event_id": _is_uuid,
    "device_id": _is_text,
    "key_id": _is_hash,
    "monotonic_seq": _is_positive_int,
    "prev_hash": _is_hash,
    "event_type": lambda v: isinstance(v, str) and v in set(EventType),
    "part_id": _is_text_or_null,
    "machine_id": _is_text_or_null,
    "actor_id": _is_text,
    "occurred_at": _is_utc_time,
    "corrects_event_id": lambda v: v is None or _is_uuid(v),
    "payload": lambda v: isinstance(v, dict),
}


# ------------------------------------------------------------------------ checking


def verify_event(event: SignedEvent, keys: KeyRing) -> Verdict:
    """Check one event on its own: form, hash, key ownership and signature."""
    try:
        body = event.body()
    except MalformedEventError:
        return Verdict.MALFORMED
    if hash_body(event.canonical_body) != event.event_hash:
        return Verdict.HASH_MISMATCH
    public_key = keys.get((body["device_id"], body["key_id"]))
    if public_key is None:
        return Verdict.UNKNOWN_KEY
    try:
        public_key.verify(
            bytes.fromhex(event.signature),
            _SIGNATURE_TAG + bytes.fromhex(event.event_hash),
        )
    except (InvalidSignature, ValueError):
        return Verdict.BAD_SIGNATURE
    return Verdict.OK


def admit_event(
    event: SignedEvent, keys: KeyRing, head: ChainHead, known_hashes: Mapping[str, str]
) -> Verdict:
    """Decide whether an incoming event may be appended after ``head``.

    ``known_hashes`` maps every accepted event_id to its event_hash, which makes a
    retried upload harmless: the same event again is DUPLICATE, not an error. The
    signature is checked first, so unauthenticated input never reaches the
    sequence rules. Only OK means "append this".
    """
    verdict = verify_event(event, keys)
    if verdict is not Verdict.OK:
        return verdict
    body = event.body()
    if body["device_id"] != head.device_id:
        raise ValueError("head belongs to a different device")
    return _check_position(event, body, head, known_hashes)


def _check_position(
    event: SignedEvent, body: dict[str, Any], head: ChainHead, known_hashes: Mapping[str, str]
) -> Verdict:
    """Compare an event with its device's chain so far."""
    known_hash = known_hashes.get(body["event_id"])
    if known_hash is not None:
        return Verdict.DUPLICATE if known_hash == event.event_hash else Verdict.ID_CONFLICT
    if body["monotonic_seq"] > head.monotonic_seq + 1:
        return Verdict.SEQ_GAP
    if body["monotonic_seq"] <= head.monotonic_seq:
        return Verdict.SEQ_REUSED
    if body["prev_hash"] != head.event_hash:
        return Verdict.BROKEN_LINK
    return Verdict.OK


@dataclass(frozen=True)
class Finding:
    """One problem found by audit_log. ``index`` is the position in the input."""

    index: int
    verdict: Verdict
    device_id: str | None = None
    monotonic_seq: int | None = None
    event_id: str | None = None


def audit_log(events: Iterable[SignedEvent], keys: KeyRing) -> list[Finding]:
    """Check a whole stored log, in ingest order, and report every problem.

    The walk carries on after a problem, treating the stored event as the new head,
    so one bad row gives one or two findings instead of condemning every later row.
    An event can appear twice, once for its content and once for its position.

    Rows missing from the end of a chain leave no trace here; only comparison with
    an anchored batch reveals them.
    """
    findings: list[Finding] = []
    heads: dict[str, ChainHead] = {}
    known_hashes: dict[str, str] = {}
    for index, event in enumerate(events):
        content = verify_event(event, keys)
        if content is Verdict.MALFORMED:
            findings.append(Finding(index, content))
            continue
        body = event.body()
        device_id, seq = body["device_id"], body["monotonic_seq"]
        head = heads.get(device_id, ChainHead(device_id))
        position = _check_position(event, body, head, known_hashes)
        findings.extend(
            Finding(index, verdict, device_id, seq, body["event_id"])
            for verdict in (content, position)
            if verdict is not Verdict.OK
        )
        known_hashes.setdefault(body["event_id"], event.event_hash)
        if seq > head.monotonic_seq:
            heads[device_id] = ChainHead(device_id, seq, event.event_hash)
    return findings


# --------------------------------------------------------------------- Merkle tree
#
# The tree of RFC 6962 / RFC 9162 (Certificate Transparency). Leaves and inner nodes
# are hashed with different prefixes, and an odd node is never duplicated, so two
# different lists of leaves cannot share a root. For event batches, the leaves are
# bytes.fromhex(event_hash) in ingest order.


def merkle_root(leaves: Sequence[bytes]) -> str:
    """Return the root hash, as hex, of a non-empty list of leaves."""
    if not leaves:
        raise ValueError("cannot build a Merkle tree without leaves")
    return _subtree_hash(leaves).hex()


def merkle_proof(leaves: Sequence[bytes], index: int) -> list[str]:
    """Return the sibling hashes, leaf level first, that prove ``leaves[index]``."""
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    if len(leaves) == 1:
        return []
    split = _split_point(len(leaves))
    if index < split:
        return merkle_proof(leaves[:split], index) + [_subtree_hash(leaves[split:]).hex()]
    return merkle_proof(leaves[split:], index - split) + [_subtree_hash(leaves[:split]).hex()]


def verify_merkle_proof(
    leaf: bytes, index: int, leaf_count: int, proof: Sequence[str], root: str
) -> bool:
    """Check that ``leaf`` sits at ``index`` in the ``leaf_count``-leaf tree of ``root``.

    ``leaf_count`` and ``root`` must come from the anchored record, not from whoever
    supplied the proof. Follows RFC 9162, section 2.1.3.2.
    """
    if not 0 <= index < leaf_count:
        return False
    node, last = index, leaf_count - 1
    current = _leaf_hash(leaf)
    for sibling_hex in proof:
        if last == 0:
            return False
        try:
            sibling = bytes.fromhex(sibling_hex)
        except ValueError:
            return False
        if node % 2 == 1 or node == last:
            current = _node_hash(sibling, current)
            while node % 2 == 0 and node != 0:  # skip levels with no right sibling
                node, last = node // 2, last // 2
        else:
            current = _node_hash(current, sibling)
        node, last = node // 2, last // 2
    return last == 0 and current.hex() == root


def _leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split_point(count: int) -> int:
    """Return the largest power of two smaller than ``count`` (count >= 2)."""
    return 1 << ((count - 1).bit_length() - 1)


def _subtree_hash(leaves: Sequence[bytes]) -> bytes:
    if len(leaves) == 1:
        return _leaf_hash(leaves[0])
    split = _split_point(len(leaves))
    return _node_hash(_subtree_hash(leaves[:split]), _subtree_hash(leaves[split:]))
