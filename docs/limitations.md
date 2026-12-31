# Limitations

The cryptography here protects records, not reality. This page lists what that leaves open, and
then the shortcuts this proof of concept takes.

## Limits of the approach

### Shadow maintenance

Work that nobody records leaves no trace. The opposite also happens: work is recorded but never
done. Both produce a log that passes every integrity check.

The software can only point out contradictions:

- a meter that runs backwards, or faster than the calendar allows
- a part installed on two machines, or two parts in one position
- a removal from a machine the part was not on

Consistent false entries stay invisible. Finding them takes evidence from outside the log, such
as parts invoices, telematics, photos, a second signature or a physical inspection.

### Consumables and serialised parts

A serialised part has an identity, so it has a history. Filters, seals and oil are known only by
lot. The log can answer "which machines received items from this lot?", which is what a recall
needs. It cannot say which individual filter is where, so lots get no remaining-life estimate.

Serial numbers are only as good as the label. A swapped or copied nameplate gives a part someone
else's history, and nothing here would notice.

### Clock drift

`occurred_at` comes from the device and can be wrong by accident or on purpose. The verifier warns
if an event is dated more than five minutes after the server received it, or more than five minutes
before the device's previous event. A long delay between the event and its upload is normal and is
not reported.

Within one device, the sequence number gives the true order. Between devices, events are sorted by
claimed time, so two tablets working on the same part within minutes of each other can end up in the
wrong order. That usually shows up as a contradiction, but not always.

What can be relied on is an upper limit: an anchored event existed when the ledger recorded it.

### Key revocation

The server judges a revoked key by its own clock, not by the date in the event. Otherwise a thief
could simply back-date. This has consequences:

- Events accepted before the revocation remain valid, including any that a thief signed before the
  theft was reported. Those need a manual review.
- Honest events still waiting on the device at that moment are refused too, and stay in quarantine.
- A key identifies a tablet, not a person. A shared or unlocked tablet signs for whoever holds it.

### The window before anchoring

Until events are anchored, whoever runs the server can drop the newest ones unnoticed. The
verifier prints how many are exposed. Anchoring more often makes the window smaller. The device
still has its own copy, but only if somebody compares the two.

Anchoring also proves nothing about events that never reached the server. If a tablet is lost
before it uploads, its events are gone.

### Quarantine blocks a device

When the server refuses an event, the device keeps recording but uploads nothing after that event,
because the chain would have a hole. This is deliberate, and it means that one bad event can leave a
device silently behind. Real use needs an alert for it. If the chain has truly diverged, for example
after restoring a tablet from a backup, the device must be enrolled again under a new `device_id`.

### Remaining life is an assumption, not a prediction

The design lives, rebuild percentages and the 70% to 125% range are invented. Synthetic data can show
that the arithmetic works, not that the result is right. Real use would need failure and rebuild
records for each component type. Load, temperature, oil condition and operator behaviour are ignored.

Two cases make the result wrong without any warning in the passport itself:

- **Parts with earlier use.** Hours before a part's first `INSTALL` in the log are unknown and count
  as zero, so the part looks younger than it is.
- **Replaced hour meters.** Lower readings from a new meter add no hours until they pass the old
  value. The verifier does warn that the meter ran backwards.

### Personal data

An append-only log cannot forget, which conflicts with rights to erasure such as those in the GDPR.
`actor_id` should therefore be a pseudonym, with the mapping to a person kept elsewhere, where it can
be deleted. Free text in payloads needs the same care. Nothing personal reaches the ledger.

## Shortcuts in this proof of concept

- **The ledger is a local file.** Anyone who can edit the database can edit it too. It shows the
  interface and offers no protection.
- **The Python code talks to SQLite only.** The whole of `schema.sql`, including the PostgreSQL-only
  triggers and constraint, was checked once by hand on PostgreSQL 19 (through PGlite) with the simulated
  fleet loaded. The test suite does not repeat that check, and older versions have not been tried.
- **Private keys are held in memory** and, in the simulation, derived from a seed. Real devices should
  use a hardware-backed key store.
- **Receipts are not signed.** The device trusts the connection. A forged receipt could mark an event
  as `SYNCED` although the server never stored it.
- **Any registered device may correct any event.** There are no roles or approvals.
- **There is one server process.** `ingest_seq` is assigned without handling concurrent writers.
- **Nested assemblies are not modelled.** A part is on a machine, not inside another part.
