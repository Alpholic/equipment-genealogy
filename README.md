# equipment-genealogy

A small Python reference for tracking heavy-equipment components across machines. It covers
three things:

- **Component genealogy:** which part was on which machine, when, and for how many hours.
- **An offline-signed maintenance log:** tablets sign events without a network and upload
  them later. Changes made afterwards can be detected.
- **A remaining-life range** for serialised parts, in which a rebuild lowers a part's age but
  never resets it to zero.

This is a proof of concept with synthetic data. Do not use it to make maintenance decisions.

## Integrity is not truth

The whole project rests on this distinction:

| Question | Can this answer it? |
|---|---|
| Is this the event the tablet signed? | Yes, by signature and hash |
| Is anything missing or reordered? | Yes, by per-device sequence numbers and hash chains |
| Did the operator rewrite or cut the log later? | Yes, for events that have been anchored |
| Did the maintenance really happen? | **No** |
| Was the meter reading correct? | **No.** Only contradictions between readings show up |
| Was the named technician holding the tablet? | **No** |

A signed false statement passes every check. One of the tests demonstrates this
(`test_a_signed_lie_passes_every_check`).

## Architecture

```
  FIELD, often offline                    SERVER                         OUTSIDE

  +---------------------+      +-----------------------------+
  | tablet              |      | admit_event                 |
  |                     |      |   signature, sequence,      |
  | sign (Ed25519)      |      |   chain link, duplicates    |
  |   |                 |      |   |                         |
  |   v                 | JSON |   v                         |
  | offline queue ------+----->| lifecycle_events            |
  |   PENDING_SYNC      | batch|   append-only               |
  |   SYNCED        <---+------|   |                         |
  |   QUARANTINED       |receipt   |                         |
  +---------------------+      |   +--> part_current_state   |
                               |   |      (rebuildable cache)|      +---------------+
                               |   +--> life model           |      | ledger        |
                               |   +--> Merkle root ---------+----->|  root, counts,|
                               +-----------------------------+      |  time         |
                                              |                     +-------+-------+
                                              |                             |
                                              +---------> verify.py <-------+
```

The database holds everything. The ledger holds one hash per batch, so the database's owner
cannot quietly rewrite it.

## Why hybrid, and not blockchain-only

- **Tablets are offline for days.** They need to record work without waiting for a network or
  for agreement on a global order.
- **Published data cannot be taken back.** Part numbers, readings and names on a ledger stay
  there. Here only a Merkle root and two counters leave the server.
- **The useful questions are relational.** "Which machines got filters from this lot?" is an
  ordinary SQL query.
- **It would not make the data any truer.** A ledger preserves a wrong reading just as
  faithfully as a right one.

A database alone is not enough either. Its owner could swap a device key, re-sign the whole
log and leave a perfectly consistent chain. Only the anchor exposes that, as
`test_only_the_ledger_exposes_a_fully_resigned_log` shows.

**You may not need a blockchain at all.** Inside one company, an RFC 3161 timestamping service
can fill the same role for less. A shared ledger earns its cost when parties who do not trust
each other rely on the same history, such as buyers of used machines, lessors and insurers.
`LedgerAnchor` in `src/anchor.py` has two methods, so either can be plugged in.

## Try it

Requires Python 3.11 or later.

```
python -m pip install "cryptography>=42" "pytest>=8"
python src/sim.py --out demo
python src/verify.py demo
python src/dashboard.py demo --open
python -m pytest
```

`sim.py` generates three years of work on 12 excavators and plants two faults. One upload
arrives out of order, which the server refuses and the tablet repairs by sending it again. Then
someone with database access turns a failed pump inspection into a pass. `verify.py` finds that
record and prints the pump's passport. This is its output, shortened:

```
INTEGRITY
  Events             1787 from 5 devices
  Unreliable events  1
  Anchored batches   38, of which 37 fully proven
  Merkle proofs      1725 events proven against the ledger
  Not yet anchored   61 newest events, which could be removed unnoticed
  FAIL  record 854 (TAB-1 #210): HASH_MISMATCH, the text was changed after it was signed
  FAIL  anchored batch, records 853 to 903: 1 not as anchored

PART PASSPORT  HP-210-0001
  Status             INSTALLED on EX-05 at MAIN_PUMP
  Fitted to          EX-01 MAIN_PUMP, 2023-01-02 to 2024-08-26, 4876 h
                     EX-07 MAIN_PUMP, 2024-09-09 to 2025-12-01, 3890 h
                     EX-05 MAIN_PUMP, 2025-12-15 to now, 139 h
  Cumulative hours   8905 h (a rebuild never resets this)
  Rebuilds           2
  Effective age      2878 h
  Remaining life     4122 to 9622 h, nominal 7122 h
                     (from assumed percentages, not fitted to failure data)

RESULT  NOT INTACT, see the lines marked FAIL
```

The exit code is 0 for an intact log, 1 for a damaged one and 2 if it could not be checked.
Use `--part` to choose a part, and `sim.py --clean` to generate data without the tampering.

`dashboard.py` writes the same results to `demo/dashboard.html`, in English and Turkish: the
state of the log, the fleet, and a passport for every serialised part. The page is a single
file that needs no server or network. It is a snapshot and checks nothing itself, so use
`verify.py` to check a log that someone else gives you.

## Scope

**Included:** signing, offline queueing, idempotent upload, append-only storage, corrections,
Merkle anchoring to a mock ledger, usage hours, a remaining-life range, a verifier, and a
read-only results page.

**Left out:** a network API, user accounts, key storage in hardware, a real ledger, sensor
integration, nested assemblies, and any life model fitted to real failures.

[docs/limitations.md](docs/limitations.md) explains what the design cannot do and which
shortcuts this PoC takes. Read it before reusing anything here.

## Layout

| Path | Purpose |
|---|---|
| `src/schema.sql` | Tables, for PostgreSQL. The part above the marker also runs on SQLite |
| `src/crypto_log.py` | Canonical JSON, hash chains, signatures, Merkle proofs |
| `src/offline_queue.py` | The tablet's queue and batch export |
| `src/anchor.py` | Ledger interface, mock ledger, batch anchoring |
| `src/life_model.py` | Corrections, usage hours, rebuilds, remaining life |
| `src/sim.py` | Synthetic fleet and a stand-in server |
| `src/verify.py` | Command-line verifier |
| `src/dashboard.py` | Writes the verifier's results to a web page |
| `src/dashboard.html` | Template for that page |
| `docs/data-model.md` | Tables, event format and the rules for reading them |
| `docs/limitations.md` | Known limits and PoC shortcuts |

## License

[MIT](LICENSE)
