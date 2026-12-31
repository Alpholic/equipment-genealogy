# equipment-genealogy

[![tests](https://github.com/Alpholic/equipment-genealogy/actions/workflows/tests.yml/badge.svg)](https://github.com/Alpholic/equipment-genealogy/actions/workflows/tests.yml)
[Türkçe](README.tr.md)

A maintenance log for heavy equipment that a buyer can check, and that says how far to trust it.
It is a small Python reference that covers:

- **Component genealogy:** which part was on which machine, when, and for how many hours.
- **An offline-signed log:** tablets sign events without a network and upload them later.
  Changes made afterwards can be detected.
- **Evidence:** which hours the machine measured itself, and which rebuilds a second person
  confirmed. Weak evidence widens the remaining-life range.
- **A part passport:** a file that lets a buyer check one part's history, and that nothing about
  it was left out, without seeing the rest of the fleet.

This is a proof of concept with synthetic data. Do not use it to make maintenance decisions.

![The results page: the log is not intact, one inspection was changed after it was signed](docs/dashboard.png)

## Integrity is not truth

The whole project rests on this distinction:

| Question | Can this answer it? |
|---|---|
| Is this the event the tablet signed? | Yes, by signature and hash |
| Is anything missing or reordered? | Yes, by per-device sequence numbers and hash chains |
| Did the operator rewrite or cut the log later? | Yes, for events that have been anchored |
| Did the maintenance really happen? | **No** |
| Was the meter reading correct? | **Partly.** If the machine signs its own meter, hours typed too low show up |
| Was the named technician holding the tablet? | **No** |

A signed false statement passes every check. One of the tests demonstrates this
(`test_a_signed_lie_passes_every_check`).

## Evidence: what stands behind a record

Since signatures cannot make a statement true, the log also records who else can back it up:

| Claim | Independent evidence | Effect |
|---|---|---|
| Hours run | A unit in the machine signs the hour meter itself | The passport states what share of the hours was measured this way |
| A rebuild | A second person confirms it, from another device | Without it, the low end of the remaining-life range ignores the rebuild |

A rebuild makes a part look younger, so inventing one pays. In the demo, a pump with two rebuilds,
one of them unconfirmed, has 776 to 9622 hours left. With both confirmed it would be 4122 to 9622.

## What gets noticed

`python src/attacks.py` builds small logs, cheats on them in 15 ways, and counts how often the
checks notice. "With evidence" adds the machine units and the inspector:

```
NOTICED, out of 20                                  tablets only  with evidence

The log is changed afterwards
  a record is edited                                          20             20
  a record and its hash are edited                            20             20
  a record's search column is edited                          20             20
  a record is deleted                                         20             20
  anchored records are cut off the end                        20             20
  the whole log is signed again with a new key                20             20
  records are cut off before they are anchored                 0              0

The seller's passport is dishonest
  an event is edited                                          20             20
  an event about the part is left out                         20             20
  an old passport is shown as current                         20             20
  the machine's latest reading is left out                     0              0

A person signs something false
  an inspection is dated back                                 20             20
  hours are typed too low                                      0             20
  a rebuild is signed but never done                           0             20
  a false rebuild is confirmed by an accomplice                0              0
```

The zeros matter as much as the rest. Records that were never anchored can disappear, two people can
lie together, and a seller can leave out the machine's latest meter reading, so a buyer should read
that meter. The numbers describe these scripted cheats, not cheating in general.

## Architecture

```
  FIELD, often offline                    SERVER                         OUTSIDE

  +---------------------+      +-----------------------------+
  | tablet, machine     |      | admit_event                 |
  | unit or inspector   |      |   signature, sequence,      |
  |                     |      |   chain link, duplicates    |
  | sign (Ed25519)      |      |   |                         |
  |   |                 | JSON |   v                         |
  |   v                 | batch| lifecycle_events            |
  | offline queue ------+----->|   append-only               |
  |   PENDING_SYNC      |      |   |                         |
  |   SYNCED        <---+------|   +--> part_current_state   |
  |   QUARANTINED       |receipt   |      (rebuildable cache)|      +---------------+
  +---------------------+      |   +--> life model           |      | ledger        |
                               |   +--> two Merkle roots ----+----->|  roots, counts|
                               +--------------+--------------+      |  time         |
                                              |                     +-------+-------+
                                              |                             |
                               whole log:     +---------> verify.py <-------+
                                              |                             |
                               one part:      +--> passport file --> buyer <+
```

The database holds everything. The ledger holds two hashes per batch, so the database's owner
cannot quietly rewrite it. One hash covers the events. The other covers an index with one entry
per part, made from all its events, which is what lets a passport prove that none was left out.

## Why hybrid, and not blockchain-only

- **Tablets are offline for days.** They need to record work without waiting for a network or
  for agreement on a global order.
- **Published data cannot be taken back.** Part numbers, readings and names on a ledger stay
  there. Here only two hashes and two counters leave the server.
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
```

`sim.py` generates three years of work on 12 excavators and plants two faults. One upload
arrives out of order, which the server refuses and the tablet repairs by sending it again. Then
someone with database access turns a failed pump inspection into a pass. `verify.py` finds that
record and prints the pump's passport. This is its output, shortened:

```
INTEGRITY
  Events             2201 from 15 devices
  Unreliable events  1
  Anchored batches   38, of which 37 fully proven
  Merkle proofs      2128 events proven against the ledger
  Not yet anchored   72 newest events, which could be removed unnoticed
  FAIL  record 1057 (TAB-1 #210): HASH_MISMATCH, the text was changed after it was signed
  FAIL  anchored batch, records 1056 to 1119: 1 not as anchored

PART PASSPORT  HP-210-0001
  Status             INSTALLED on EX-05 at MAIN_PUMP
  Fitted to          EX-01 MAIN_PUMP, 2023-01-02 to 2024-08-26, 4876 h
                     EX-07 MAIN_PUMP, 2024-09-09 to 2025-12-01, 3890 h
                     EX-05 MAIN_PUMP, 2025-12-15 to now, 139 h
  Cumulative hours   8905 h (a rebuild never resets this)
                     8380 h (94%) measured by the machines themselves
  Rebuilds           2, of which 1 confirmed by a second person
  Effective age      2878 h
                     6224 h without unconfirmed rebuilds
  Remaining life     776 to 9622 h, nominal 7122 h
                     (from assumed percentages, not fitted to failure data)

RESULT  NOT INTACT, see the lines marked FAIL
```

The exit code is 0 for an intact log, 1 for a damaged one and 2 if it could not be checked.
Use `--part` to choose a part, and `sim.py --clean` to generate data without the tampering.

`dashboard.py` writes the same results to `demo/dashboard.html`, in English and Turkish. The page
is a single file that needs no server or network. It is a snapshot and checks nothing itself, so use
`verify.py` to check a log that someone else gives you.

### Hand over one part

```
python src/passport.py export demo HP-210-0002
python src/passport.py check demo/HP-210-0002.passport.json --ledger demo/ledger.jsonl
```

The first command is the seller's, the second the buyer's. The check fails if an event was changed
or left out, and says so if the passport is older than the ledger. Try the export with
`HP-210-0001`, the pump with the altered inspection: it is refused.

### Run the tests

```
python -m pytest
```

They also run on Linux and Windows for every push, along with a job that loads the schema and the
simulated fleet into PostgreSQL.

## Scope

**Included:** signing, offline queueing, idempotent upload, append-only storage, corrections,
Merkle anchoring to a mock ledger, independent evidence, usage hours, a remaining-life range, a
verifier, a passport for single parts, and a read-only results page.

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
| `src/life_model.py` | Corrections, confirmations, usage hours, rebuilds, remaining life |
| `src/sim.py` | Synthetic fleet and a stand-in server |
| `src/verify.py` | Command-line verifier for a whole log |
| `src/passport.py` | Exports and checks the passport of one part |
| `src/attacks.py` | Cheats on small logs and counts what is noticed |
| `src/dashboard.py` | Writes the verifier's results to a web page |
| `src/dashboard.html` | Template for that page |
| `docs/data-model.md` | Tables, event format and the rules for reading them |
| `docs/limitations.md` | Known limits and PoC shortcuts |

## License

[MIT](LICENSE)
