"""Usage history and a remaining-life range for serialised parts.

Two separate numbers are kept for every part:

* cumulative hours: every hour the part has run, across all machines. A rebuild never
  reduces it.
* effective age: the hours the model treats the part as having. A rebuild lowers it to
  a fixed percentage of its previous value, never to zero. This is the "virtual age"
  idea of Kijima's general-repair models (type II).

Evidence decides how wide the range is. A rebuild makes a part look younger, so it pays
to invent one. The low end of the range therefore counts only rebuilds that a second
person has confirmed; the nominal value and the high end count all of them.

The model's percentages are placeholders, not values fitted to failure data. The output
is a range that follows from stated assumptions, not a prediction of failure.

The model reads what the log says. It can point out contradictions (a meter running
backwards, a part on two machines), but consistent false entries pass unnoticed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from typing import Any

from crypto_log import EventType, SignedEvent, canonical_json

# Allowance for device clocks that are off, when comparing meters with the calendar.
CLOCK_TOLERANCE_HOURS = 24


# ------------------------------------------------------------------------- timeline


@dataclass(frozen=True)
class Entry:
    """One log event, reduced to what the usage history needs."""

    event_id: str
    event_hash: str
    event_type: str
    device_id: str
    actor_id: str
    part_id: str | None
    machine_id: str | None
    occurred_at: datetime
    corrects_event_id: str | None
    payload: Mapping[str, Any]
    is_measured: bool = False  # a meter reading signed by a unit in the machine itself

    @property
    def meter_hours(self) -> int | None:
        """The machine's hour meter in whole hours, or None if absent or unusable."""
        value = self.payload.get("meter_hours")
        is_usable = isinstance(value, int) and not isinstance(value, bool) and value >= 0
        return value if is_usable else None

    def __str__(self) -> str:
        return f"{self.event_type} {self.event_id[:8]}"


@dataclass(frozen=True)
class Timeline:
    """The log as the model reads it.

    ``recorded`` holds every event as written, in ingest order. ``effective`` holds the
    events that count: corrections applied, voided events left out, ordered by the time
    the devices claimed. ``confirmed`` holds the ids of events that a second person
    vouches for.
    """

    recorded: tuple[Entry, ...]
    effective: tuple[Entry, ...]
    confirmed: frozenset[str]
    issues: tuple[str, ...]


def build_timeline(
    events: Iterable[SignedEvent], units: Mapping[str, str] | None = None
) -> Timeline:
    """Read events in ingest order and apply CORRECTION and CONFIRM events to a copy.

    A correction's payload has a ``reason`` and a ``replacement_payload``: an object that
    stands in for the original payload, or null to void the event. It must name the same
    part and machine as its target. A wrong part or machine is therefore fixed by voiding
    the event and recording a new one. If an event is corrected twice, the correction
    ingested last wins.

    A confirmation's payload has ``confirms_event_hash``, so it vouches for one exact text
    and lapses if that event is corrected. It must come from another device and another
    person than the event itself.

    ``units`` maps the device id of each unit built into a machine to that machine.
    Events should already have passed signature checks.
    """
    recorded = tuple(_to_entry(event, units or {}) for event in events)
    by_id = {entry.event_id: entry for entry in recorded}
    issues: list[str] = []
    corrections: dict[str, Entry] = {}
    for entry in recorded:
        if entry.event_type != EventType.CORRECTION:
            continue
        problem = _correction_problem(entry, by_id.get(entry.corrects_event_id or ""))
        if problem:
            issues.append(f"{entry} ignored: {problem}")
        else:
            corrections[entry.corrects_event_id or ""] = entry

    effective = []
    for entry in recorded:
        if entry.event_type == EventType.CORRECTION:
            continue
        correction = corrections.get(entry.event_id)
        if correction is None:
            effective.append(entry)
        elif correction.payload["replacement_payload"] is not None:
            payload = correction.payload["replacement_payload"]
            effective.append(replace(entry, payload=payload, is_measured=False))
    effective.sort(key=lambda entry: entry.occurred_at)  # stable: ties keep ingest order

    by_hash = {entry.event_hash: entry for entry in recorded}
    confirmed = set()
    for entry in effective:
        if entry.event_type != EventType.CONFIRM:
            continue
        target = by_hash.get(str(entry.payload.get("confirms_event_hash")))
        problem = _confirmation_problem(entry, target)
        if problem:
            issues.append(f"{entry} ignored: {problem}")
        elif target is not None and target.event_id not in corrections:
            confirmed.add(target.event_id)
    issues += _meter_issues(effective)
    return Timeline(recorded, tuple(effective), frozenset(confirmed), tuple(issues))


def _to_entry(event: SignedEvent, units: Mapping[str, str]) -> Entry:
    body = event.body()
    return Entry(
        event_id=body["event_id"],
        event_hash=event.event_hash,
        event_type=body["event_type"],
        device_id=body["device_id"],
        actor_id=body["actor_id"],
        part_id=body["part_id"],
        machine_id=body["machine_id"],
        occurred_at=datetime.fromisoformat(body["occurred_at"]),
        corrects_event_id=body["corrects_event_id"],
        payload=body["payload"],
        is_measured=body["event_type"] == EventType.METER_READING
        and body["machine_id"] is not None
        and units.get(body["device_id"]) == body["machine_id"],
    )


def _correction_problem(correction: Entry, target: Entry | None) -> str | None:
    """Return why a correction cannot be applied, or None if it can."""
    if target is None:
        return "the event it corrects is not in the verified log"
    if target.event_type == EventType.CORRECTION:
        return "it corrects another correction; correct the original event again instead"
    if (correction.part_id, correction.machine_id) != (target.part_id, target.machine_id):
        return "it names a different part or machine than the event it corrects"
    replacement = correction.payload.get("replacement_payload", "missing")
    if replacement is not None and not isinstance(replacement, dict):
        return "replacement_payload must be an object, or null to void the event"
    return None


def _confirmation_problem(confirmation: Entry, target: Entry | None) -> str | None:
    """Return why a confirmation does not count, or None if it does."""
    if target is None:
        return "the event it confirms is not in the verified log"
    if target.event_type in (EventType.CONFIRM, EventType.CORRECTION):
        return "it confirms a confirmation or a correction instead of work"
    if (confirmation.part_id, confirmation.machine_id) != (target.part_id, target.machine_id):
        return "it names a different part or machine than the event it confirms"
    if confirmation.device_id == target.device_id or confirmation.actor_id == target.actor_id:
        return "the same person or device signed the event it confirms"
    return None


def _meter_issues(entries: Iterable[Entry]) -> list[str]:
    """Report hour meters that run backwards or faster than the calendar."""
    issues = []
    latest: dict[str, tuple[int, datetime]] = {}
    for entry in entries:
        meter = entry.meter_hours
        if entry.machine_id is None or meter is None:
            continue
        if entry.machine_id in latest:
            previous, seen_at = latest[entry.machine_id]
            elapsed = int((entry.occurred_at - seen_at).total_seconds() // 3600)
            step = f"{entry.machine_id} meter went from {previous} h to {meter} h"
            if meter < previous:
                issues.append(f"{entry}: {step}")
            elif meter - previous > elapsed + CLOCK_TOLERANCE_HOURS:
                issues.append(f"{entry}: {step} within {elapsed} h of calendar time")
        latest[entry.machine_id] = (meter, entry.occurred_at)
    return issues


# -------------------------------------------------------------------- part histories


class PartStatus(StrEnum):
    """Where a part is. Must match the CHECK constraint in schema.sql."""

    IN_STOCK = "IN_STOCK"
    INSTALLED = "INSTALLED"
    REMOVED = "REMOVED"
    RETIRED = "RETIRED"


@dataclass(frozen=True)
class Part:
    """Reference data of one serialised part."""

    part_id: str
    component_type: str
    design_life_hours: int | None


@dataclass(frozen=True)
class ModelParameters:
    """Assumptions of the model. Give every changed set its own ``version``."""

    version: str = "virtual-age-1.1.0"
    # Effective age left after a rebuild, as a percentage of the age before it.
    rebuild_age_percent: Mapping[str, int] = field(
        default_factory=lambda: {
            "ENGINE": 40,
            "FINAL_DRIVE": 50,
            "HYDRAULIC_PUMP": 45,
            "SWING_MOTOR": 50,
        }
    )
    other_rebuild_age_percent: int = 60
    # The range: life reached by weak and by strong parts, relative to design life.
    low_life_percent: int = 70
    high_life_percent: int = 125

    def __post_init__(self) -> None:
        percentages = (*self.rebuild_age_percent.values(), self.other_rebuild_age_percent)
        if not all(1 <= percent <= 100 for percent in percentages):
            raise ValueError("a rebuild must leave between 1% and 100% of the effective age")
        if not 0 < self.low_life_percent <= 100 <= self.high_life_percent:
            raise ValueError("the life range must include 100% of design life")

    def age_percent_after_rebuild(self, component_type: str) -> int:
        """Return the share of effective age that a rebuild leaves in place."""
        return self.rebuild_age_percent.get(component_type, self.other_rebuild_age_percent)


DEFAULT_PARAMETERS = ModelParameters()


@dataclass(frozen=True)
class Stint:
    """One period of a part on one machine. ``removed_at`` is None while it lasts.

    ``measured_hours`` is the share of ``hours`` that lies between two readings signed by
    the machine's own unit, so that it does not rest on a typed number.
    """

    machine_id: str
    position: str | None
    installed_at: datetime
    removed_at: datetime | None = None
    hours: int = 0
    measured_hours: int = 0


@dataclass(frozen=True)
class PartHistory:
    """What the log says about one part.

    ``cautious_age_hours`` is the effective age if unconfirmed rebuilds are not counted.
    """

    part: Part
    status: PartStatus
    stints: tuple[Stint, ...]
    rebuild_count: int
    confirmed_rebuild_count: int
    effective_age_hours: int
    cautious_age_hours: int
    issues: tuple[str, ...]

    @property
    def cumulative_hours(self) -> int:
        """All hours ever run. Rebuilds do not reduce this."""
        return sum(stint.hours for stint in self.stints)

    @property
    def measured_hours(self) -> int:
        """The cumulative hours that the machines measured themselves."""
        return sum(stint.measured_hours for stint in self.stints)

    @property
    def current_stint(self) -> Stint | None:
        """The machine and position the part is on now, if it is installed."""
        return self.stints[-1] if self.status == PartStatus.INSTALLED else None


def replay_part(
    part: Part, timeline: Timeline, parameters: ModelParameters = DEFAULT_PARAMETERS
) -> PartHistory:
    """Work out one part's history from the log.

    Hours accrue from every meter reading of the machine the part is on, not only from
    events that name the part. A reading lower than the one before it adds nothing.
    """
    status = PartStatus.IN_STOCK
    stints: list[Stint] = []
    meter: int | None = None
    measured_from: int | None = None
    age = cautious_age = rebuilds = confirmed_rebuilds = 0
    issues: list[str] = []

    for entry in timeline.effective:
        installed_on = stints[-1].machine_id if status == PartStatus.INSTALLED else None
        reading = entry.meter_hours
        if installed_on is not None and entry.machine_id == installed_on and reading is not None:
            ran = max(0, reading - meter) if meter is not None else 0
            hours = stints[-1].hours + ran
            measured = stints[-1].measured_hours
            age += ran
            cautious_age += ran
            meter = reading if meter is None else max(meter, reading)
            if entry.is_measured:
                if measured_from is None:
                    measured_from = reading
                measured = min(hours, max(measured, reading - measured_from))
            stints[-1] = replace(stints[-1], hours=hours, measured_hours=measured)
        if entry.part_id != part.part_id:
            continue

        if entry.event_type == EventType.INSTALL:
            if installed_on is not None:
                issues.append(
                    f"{entry}: fitted to {entry.machine_id} while still on {installed_on}"
                )
                stints[-1] = replace(stints[-1], removed_at=entry.occurred_at)
            elif status == PartStatus.RETIRED:
                issues.append(f"{entry}: fitted to {entry.machine_id} after being retired")
            if reading is None:
                issues.append(f"{entry}: no usable meter reading, so hours may be missing")
            position = entry.payload.get("position")
            stints.append(
                Stint(
                    machine_id=entry.machine_id or "",
                    position=position if isinstance(position, str) else None,
                    installed_at=entry.occurred_at,
                )
            )
            status, meter, measured_from = PartStatus.INSTALLED, reading, None
        elif entry.event_type == EventType.REMOVE:
            if entry.machine_id != installed_on:
                where = installed_on or "no machine"
                issues.append(f"{entry}: removed from {entry.machine_id} while on {where}")
                continue
            if reading is None:
                issues.append(f"{entry}: no usable meter reading, so hours may be missing")
            stints[-1] = replace(stints[-1], removed_at=entry.occurred_at)
            status = PartStatus.REMOVED
        elif entry.event_type == EventType.REBUILD:
            percent = parameters.age_percent_after_rebuild(part.component_type)
            rebuilds += 1
            age = _percent_rounded_up(age, percent)
            if entry.event_id in timeline.confirmed:
                confirmed_rebuilds += 1
                cautious_age = _percent_rounded_up(cautious_age, percent)
        elif entry.event_type == EventType.RETIRE:
            if installed_on is not None:
                stints[-1] = replace(stints[-1], removed_at=entry.occurred_at)
            status = PartStatus.RETIRED

    return PartHistory(
        part=part,
        status=status,
        stints=tuple(stints),
        rebuild_count=rebuilds,
        confirmed_rebuild_count=confirmed_rebuilds,
        effective_age_hours=age,
        cautious_age_hours=cautious_age,
        issues=tuple(issues),
    )


def _percent_rounded_up(value: int, percent: int) -> int:
    """Integer percentage, rounded up so that rounding never flatters a part."""
    return (value * percent + 99) // 100


# ---------------------------------------------------------------------- remaining life


@dataclass(frozen=True)
class LifeEstimate:
    """A remaining-life range, with what is needed to reproduce it.

    The same ``dataset_hash`` always means the same inputs and therefore the same range.
    """

    remaining_low_hours: int
    remaining_nominal_hours: int
    remaining_high_hours: int
    model_version: str
    dataset_hash: str


def estimate_remaining_life(
    history: PartHistory, timeline: Timeline, parameters: ModelParameters = DEFAULT_PARAMETERS
) -> LifeEstimate:
    """Subtract age from the design-life range; no bound goes below zero.

    The low bound combines a weak part with the cautious age, so every unconfirmed
    rebuild widens the range downwards. A low bound of zero means that the part could be
    worn out by now. It is a reason to inspect it, not a statement that it has failed.
    """
    design_life = history.part.design_life_hours
    if design_life is None:
        raise ValueError(f"{history.part.part_id} has no design life to estimate from")

    def remaining(percent: int, age: int) -> int:
        return max(0, design_life * percent // 100 - age)

    return LifeEstimate(
        remaining_low_hours=remaining(parameters.low_life_percent, history.cautious_age_hours),
        remaining_nominal_hours=remaining(100, history.effective_age_hours),
        remaining_high_hours=remaining(
            parameters.high_life_percent, history.effective_age_hours
        ),
        model_version=parameters.version,
        dataset_hash=_dataset_hash(history, timeline, parameters),
    )


def _dataset_hash(history: PartHistory, timeline: Timeline, parameters: ModelParameters) -> str:
    """Fingerprint every input: reference data, model parameters and relevant events.

    Relevant events are all those that name the part or a machine it was ever fitted to,
    corrections included, in ingest order.
    """
    machines = {stint.machine_id for stint in history.stints}
    inputs = {
        "part": asdict(history.part),
        "parameters": asdict(parameters),
        "event_hashes": [
            entry.event_hash
            for entry in timeline.recorded
            if entry.part_id == history.part.part_id or entry.machine_id in machines
        ],
    }
    return hashlib.sha256(canonical_json(inputs).encode("utf-8")).hexdigest()
