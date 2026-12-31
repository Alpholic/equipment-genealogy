# Data model

The log of signed events is the only source of truth. Everything else is either reference data
or can be recomputed from the log.

| Table | Role | May it change? |
|---|---|---|
| `machines`, `parts` | Reference data | Yes |
| `device_keys` | Which public key belongs to which device, which devices are built into a machine, and when a key was revoked | Only to add or revoke |
| `lifecycle_events` | The signed log | Never. Rows are only added |
| `part_current_state` | Cache of where each part is and how many hours it has | Yes. Drop and rebuild at will |
| `anchor_batches` | Which records were anchored, under which root | Only to add the ledger's confirmation |

`device_keys` is needed because a signature proves nothing until you know whose key made it.

## The signed event

A device signs one JSON text, stored unchanged in `lifecycle_events.canonical_body`. All fields
are always present, and unused ones are `null`.

| Field | Meaning |
|---|---|
| `schema_version` | Currently `1` |
| `event_id` | UUID chosen by the device. It is also the idempotency key |
| `device_id`, `key_id` | The signing device, and the SHA-256 fingerprint of its public key |
| `monotonic_seq` | 1, 2, 3, ... per device, without gaps |
| `prev_hash` | Hash of the same device's previous event. Zeros for the first |
| `event_type` | See below |
| `part_id`, `machine_id` | At least one is required. `INSTALL` and `REMOVE` need both |
| `actor_id` | Pseudonym of the technician, as claimed on the device |
| `occurred_at` | Device clock, in UTC and whole seconds |
| `corrects_event_id` | Set on `CORRECTION` events only |
| `payload` | Details that depend on the event type |

The text is **canonical**: sorted keys, no spaces, one possible form for any content. Fractions
must be written as strings (`"10234.5"`), because languages print floating-point numbers
differently and that would change the hash.

`event_hash` is the SHA-256 of a fixed prefix plus this text. `signature` is an Ed25519
signature over the hash.

The other columns of `lifecycle_events` repeat fields of the signed text so that they can be
indexed. They are not signed. The verifier compares them with the text, and PostgreSQL also
does so on insert.

### Event types and payloads

| Type | Payload used by this code |
|---|---|
| `INSTALL` | `meter_hours`, `position` |
| `REMOVE` | `meter_hours`, `reason` |
| `METER_READING` | `meter_hours` |
| `INSPECT` | `meter_hours`, `result` |
| `REPAIR` | `meter_hours`, `work`. Does not change a part's age |
| `REBUILD` | `work_order`. Lowers effective age |
| `RETIRE` | `reason` |
| `CORRECTION` | `reason`, `replacement_payload` |
| `CONFIRM` | `confirms_event_hash` |

`meter_hours` is the machine's hour meter in whole hours. The server does not check payloads
when it accepts an event. The life model reports a missing or unusable reading when it needs one.

## Corrections

Nothing in the log is ever edited. A `CORRECTION` points to the wrong event and carries a
`replacement_payload` to use in its place, or `null` to void the event.

- It must name the same part and machine as the original. If the part or machine itself was
  wrong, void the event and record a new one.
- It cannot target another correction. To correct twice, target the original again. The
  correction ingested last wins.
- The original stays in the log, signed and visible.

## Independent evidence

Two kinds of record do not depend on the person who did the work:

- **Measured readings.** A device whose key has a `machine_id` is a unit built into that machine.
  Its `METER_READING` events for that machine count as measured. Hours between two measured
  readings of the same stint are **measured hours**. All other hours rest on typed numbers.
- **Confirmations.** A `CONFIRM` event vouches for another event. It carries that event's hash, so
  it covers one exact text and lapses if the event is corrected. It must name the same part and
  machine, and must come from another device and another `actor_id`.

Neither changes the original event. If a confirmation breaks a rule, it is ignored and reported.

## One chain per device

Offline devices cannot agree on a common order, so each has its own sequence and hash chain.
The server adds two values when it accepts an event: `ingest_seq`, its own gapless numbering,
and `received_at`, its own clock.

The server checks each uploaded event and answers with one verdict:

| Verdict | Meaning | State on the device |
|---|---|---|
| `OK` | Stored | `SYNCED` |
| `DUPLICATE` | Already stored, nothing to do | `SYNCED` |
| `SEQ_GAP` | Earlier events are missing | stays `PENDING_SYNC` |
| `MALFORMED`, `HASH_MISMATCH`, `BAD_SIGNATURE` | Damaged or forged | `QUARANTINED` |
| `UNKNOWN_KEY`, `UNKNOWN_REFERENCE` | Key, part, machine or corrected event not on file | `QUARANTINED` |
| `SEQ_REUSED`, `BROKEN_LINK`, `ID_CONFLICT` | The device's history has diverged | `QUARANTINED` |

## Anchoring

A batch covers a continuous range of `ingest_seq`. The ledger receives the first number, the count
and two Merkle roots, both using the tree of RFC 9162:

- `merkle_root` covers the batch. Its leaves are the event hashes in ingest order.
- `parts_root` covers the **part index** of the whole log up to that batch. It has one leaf per part,
  ordered by `part_id`, made from the part's id and a running hash over all events that name it.

The verifier rebuilds the part index from the events and compares it with every `parts_root`.

The verifier starts from the ledger's records, not from `anchor_batches`. Otherwise deleting the
newest events together with their batch row would go unnoticed.

## Part passports

A passport is one JSON file about one serialised part. It contains the part's nameplate, every
anchored event that names it, the few meter readings its hours depend on, the public keys, a Merkle
proof for each event, and a proof for the part's entry in the newest part index.

The buyer needs the file and the ledger's records. The check recomputes the part's entry from the
events in the file. If one was left out, added, changed or moved, the entry no longer matches
`parts_root`. If the ledger has newer records than the passport, the result is "out of date".

A passport covers the log up to the newest anchor. Events after that cannot be proven yet.

## How hours and age are derived

1. Apply the corrections, then sort events by `occurred_at`. Ties keep their ingest order.
2. While a part is on a machine, every meter reading of that machine adds hours to it,
   whichever event the reading came from.
3. **Cumulative hours** are the sum over all machines. Nothing ever lowers them.
4. **Effective age** grows by the same hours. A rebuild cuts it to a fixed percentage, between
   1% and 100%, of its value at that moment. For a pump at 45%, 4000 h becomes 1800 h.
5. **Cautious age** is the same, but counts confirmed rebuilds only.
6. **Remaining life** is a range that never goes below zero. The low end is 70% of design life
   minus the cautious age. The nominal value and the high end are 100% and 125% of design life
   minus the effective age.

This follows the "virtual age" idea of Kijima's type II general-repair model. The percentages
are placeholders. See [limitations](limitations.md#remaining-life-is-an-assumption-not-a-prediction).

Every estimate carries a `model_version` and a `dataset_hash`. The hash covers the part's
reference data, the model parameters, and every event that names the part or a machine it was
fitted to. If two estimates have the same hash, they had the same inputs.
