"""Declarative reconciler: make Vega state match the YAML directory.

Each run, regardless of what changed in git:
1. Load every YAML in detections/.
2. Fetch every detection from Vega.
3. Classify by externalId: create / update / delete.
4. Skip no-op updates by comparing the desired payload to the current Vega state.
5. Apply creates and updates in chunks of BATCH_SIZE. Each call is one
   transaction: the API returns a per-detection `results` array that names the
   offending rules, but a single invalid detection rolls the whole chunk back.
   Deletes are single-shot (the API has no bulk delete).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

import yaml

from .client import MODIFY_LABELS_MAX, VegaAPIError, VegaClient
from .consts import MANAGED_LABEL, SKILL_IDS_MAX, UNCLEARABLE_TEXT_FIELDS, DetectionMode
from .labels import ManagedLabel, is_managed_label
from .plan import (
    ActionKind,
    ActionResult,
    Blocked,
    Plan,
    Planned,
    SyncReport,
    Write,
)
from .translator import (
    CONTEXT_CELL_TYPES,
    cell_type,
    context_cell_allowed,
    context_cell_payload,
    detection_skill_ids,
    frequency_interval_seconds,
    lookback_gap,
    is_library_file,
    library_state_input,
    yaml_to_create_input,
    yaml_to_update_input,
)
from .utils import UniqueKey, chunks, load_unique, yaml_files

BATCH_SIZE = 100  # createDetections / updateDetections cap per call


@dataclass
class DetectionPlan(Plan):
    # Library detections go through setLibraryDetectionsState, which adds one
    # that is missing and moves one that is there, so both lists share a call.
    library_adds: list[Write] = field(default_factory=list)
    library_states: list[Write] = field(default_factory=list)
    library_overrides: list[Write] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"{super().summary()} "
            f"library_adds={len(self.library_adds)} "
            f"library_states={len(self.library_states)} "
            f"library_overrides={len(self.library_overrides)}"
        )


def _planned(payload: dict[str, Any]) -> Write:
    return Planned(payload["externalId"], payload["name"], payload)


def _load_detection_file(path: Path) -> dict[str, Any] | None:
    with open(path, "r", encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    if doc is not None and "id" not in doc:
        raise ValueError(f"{path}: YAML missing required 'id'")
    return doc


def load_yaml_detections(detections_dirs: Iterable[Path]) -> list[dict[str, Any]]:
    return load_unique(
        (f for d in detections_dirs for f in yaml_files(d)),
        _load_detection_file,
        [UniqueKey("id", lambda doc: str(doc["id"]))],
    )


# Fields that meaningfully describe a detection. If all of these match between
# the YAML payload and the current Vega state, the update is a no-op.
_UPDATE_DIFF_FIELDS = (
    "name",
    "severity",
    "state",
    "mode",
    "lookBackSeconds",
    "mitreTechniques",
    "references",
    "deduplicationFields",
)

# actorFields/targetFields are priority-ordered, so reordering is a real change
# and they must not go through the order-insensitive list compare above.
_UPDATE_DIFF_ORDERED_FIELDS = (
    "actorFields",
    "targetFields",
)

# None of these can be cleared through the API: the grouping pair because an
# omitted value and an explicit null both read as "leave unchanged", the two
# descriptions because an empty string is rejected. They are therefore only
# compared when the YAML actually sets them - otherwise a detection that once
# had a value would report a diff on every run and never converge.
_UPDATE_DIFF_UNCLEARABLE_FIELDS = (
    "groupingField",
    "groupingThreshold",
    *UNCLEARABLE_TEXT_FIELDS,
)


def _same_items(a: list | None, b: list | None) -> bool:
    return sorted(map(str, a or [])) == sorted(map(str, b or []))


def frequency_equal(yaml_value: str, vega_value: str | None) -> bool:
    # A fixed interval is stored as `@every <expr>`, so `60m` reads back as
    # `@every 60m`. Compare the resolved interval where possible so `1h` and
    # `60m` also count as equal; fall back to the literal text for cron
    # expressions, which are stored verbatim. Otherwise every run sees a
    # phantom diff and pushes a new detection version.
    if vega_value is None:
        return False

    yaml_interval = frequency_interval_seconds(yaml_value)
    if yaml_interval is not None:
        vega_interval = frequency_interval_seconds(vega_value)
        if vega_interval is not None:
            return yaml_interval == vega_interval

    return (yaml_value or "").strip() == (vega_value or "").strip()


# A cell reference is stored in canonical form: the `@other-cell` a human
# writes comes back as `@cells:<ref>/other-cell`, where <ref> is assigned by
# the server. Comparing the raw text would therefore report a diff on every
# multi-cell detection forever, so both sides are reduced to the bare name
# first. Cell names are unique within a detection, which is what makes the
# short form unambiguous. Data-source selectors are left alone: the API
# stores those exactly as written.
_CELL_REFERENCE_RE = re.compile(r"@cells:[A-Za-z0-9_-]+/")


def normalise_cell_query(query: str | None) -> str:
    return _CELL_REFERENCE_RE.sub("@", (query or "").strip())


def with_ui_context_cells(payload: dict[str, Any], vega: dict[str, Any]) -> dict[str, Any]:
    """Send the tenant's triage/investigation cell back when the file has none.

    A file without one leaves that cell to the UI. The cell is sent back as the
    tenant has it at this sync, unless the file's mode does not allow it,
    because skillIds replaces the detection's skills and the triage cell's
    skills are among them: sending the cell keeps both in step.
    """
    mode = DetectionMode(payload["mode"])
    sent = {cell_type(c) for c in payload.get("cells") or []}
    kept = [
        c
        for c in cells_the_mode_allows(vega.get("cells") or [], payload["mode"])
        if (kind := cell_type(c)) in CONTEXT_CELL_TYPES and kind not in sent
    ]
    if not kept:
        return payload
    cells = [
        context_cell_payload(c["name"], cell_type(c), c.get("instructions"), c.get("skillIds"))
        for c in kept
    ]
    return {
        **payload,
        "cells": [*(payload.get("cells") or []), *cells],
        "skillIds": detection_skill_ids(
            payload.get("skillIds") or [], cells, mode
        ),
    }


def _cells_equal(yaml_cells: list, vega_cells: list | None) -> bool:
    if vega_cells is None:
        return False
    if len(yaml_cells) != len(vega_cells):
        return False
    yk = sorted(yaml_cells, key=lambda c: c.get("name") or "")
    vk = sorted(vega_cells, key=lambda c: c.get("name") or "")
    for a, b in zip(yk, vk):
        if a.get("name") != b.get("name"):
            return False
        if normalise_cell_query(a.get("query")) != normalise_cell_query(
            b.get("query")
        ):
            return False
        if bool(a.get("trigger")) != bool(b.get("trigger")):
            return False
        if cell_type(a) != cell_type(b):
            return False
        if (a.get("instructions") or "").strip() != (b.get("instructions") or "").strip():
            return False
        if set(a.get("skillIds") or []) != set(b.get("skillIds") or []):
            return False
    return True


def is_no_op_update(
    payload: dict[str, Any], vega_state: dict[str, Any]
) -> bool:
    for f in _UPDATE_DIFF_FIELDS:
        a, b = payload.get(f), vega_state.get(f)
        if isinstance(a, list) and isinstance(b, list):
            if not _same_items(a, b):
                return False
        elif a != b:
            return False
    for f in _UPDATE_DIFF_ORDERED_FIELDS:
        if (payload.get(f) or []) != (vega_state.get(f) or []):
            return False
    # The API has returned the same skill several times on one detection, so
    # the attached set is what matters, not the list.
    vega_skill_ids = {s["id"] for s in vega_state.get("skills") or []}
    if set(payload.get("skillIds") or []) != vega_skill_ids:
        return False
    # Vega reports a disabled window as either null or 0.
    if (payload.get("deduplicationWindowSeconds") or 0) != (
        vega_state.get("deduplicationWindowSeconds") or 0
    ):
        return False
    # Only compared when the payload carries them: absent means the UI owns it.
    if "isAlwaysEscalatedToIncident" in payload and payload[
        "isAlwaysEscalatedToIncident"
    ] != bool(vega_state.get("isAlwaysEscalatedToIncident")):
        return False
    if "webhookIds" in payload and set(payload["webhookIds"]) != {
        str(w).lower() for w in vega_state.get("webhookIds") or []
    }:
        return False
    for f in _UPDATE_DIFF_UNCLEARABLE_FIELDS:
        if f in payload and payload[f] != vega_state.get(f):
            return False
    if not frequency_equal(
        payload.get("frequencyCron", ""), vega_state.get("frequencyCron")
    ):
        return False
    vega_cells = cells_the_mode_allows(vega_state.get("cells"), payload.get("mode"))
    if not _cells_equal(payload.get("cells") or [], vega_cells):
        return False
    return True


def cells_the_mode_allows(cells: list | None, mode: str | None) -> list | None:
    # A tenant detection can hold a context cell its mode no longer allows;
    # the update can't send it back, so it doesn't count as a difference.
    if cells is None or not mode:
        return cells
    m = DetectionMode(mode)
    return [c for c in cells if context_cell_allowed(cell_type(c), m)]


def build_plan(
    yaml_detections: list[dict[str, Any]],
    vega_detections: list[dict[str, Any]],
    unknown_library_ids: frozenset[str] = frozenset(),
    library_lookup_errors: Mapping[str, str] | None = None,
) -> DetectionPlan:
    vega_by_external_id = {
        d["externalId"]: d for d in vega_detections if d.get("externalId")
    }
    yaml_by_id = {str(d["id"]).strip(): d for d in yaml_detections}

    plan = DetectionPlan()

    for ext_id, ydet in yaml_by_id.items():
        vdet = vega_by_external_id.get(ext_id)
        if is_library_file(ydet):
            _plan_library(plan, ydet, vdet, unknown_library_ids, library_lookup_errors or {})
            continue
        if vdet is not None and is_library(vdet):
            # An update would turn Vega's detection into a custom copy that no
            # longer gets library updates, so the file has to say it is one.
            plan.blocked.append(
                Blocked(
                    "update",
                    ext_id,
                    str(ydet.get("name") or ext_id),
                    "this id is a Vega library detection in the tenant. Write "
                    "the file as a library detection (id, name, library: true, "
                    "state); the next pull does it for you",
                )
            )
            continue
        if vdet is not None:
            update_payload = with_ui_context_cells(yaml_to_update_input(ydet), vdet)
            if len(update_payload.get("skillIds") or []) > SKILL_IDS_MAX:
                plan.blocked.append(
                    Blocked(
                        "update",
                        ext_id,
                        str(ydet.get("name") or ext_id),
                        f"'skillIds' plus the skills of the triage cell kept from "
                        f"the UI name {len(update_payload['skillIds'])} skills; a "
                        f"detection takes at most {SKILL_IDS_MAX}. Remove some "
                        f"from 'skillIds', or write the triage cell into the file",
                    )
                )
                continue
            if is_no_op_update(update_payload, vdet):
                plan.no_op_updates += 1
                continue
            plan.updates.append(_planned(update_payload))
        else:
            plan.creates.append(_planned(yaml_to_create_input(ydet)))

    for ext_id, vdet in vega_by_external_id.items():
        if ext_id in yaml_by_id:
            continue
        # A library detection is removed only when this repository added or
        # adopted it, which the label records. Repositories from before
        # library files existed therefore never remove one.
        if is_library(vdet) and not _has_managed_label(vdet):
            continue
        plan.deletes.append(
            Planned(ext_id, vdet.get("name") or "<unknown>", vdet["id"])
        )

    return plan


def _plan_library(
    plan: DetectionPlan,
    ydet: dict[str, Any],
    vdet: dict[str, Any] | None,
    unknown_library_ids: frozenset[str],
    library_lookup_errors: Mapping[str, str],
) -> None:
    payload = library_state_input(ydet)
    ext_id, name = payload["libraryDetectionId"], payload["name"]
    edits = payload["edits"]
    if vdet is None and ext_id in library_lookup_errors:
        reason = f"could not look this id up in the Vega library: {library_lookup_errors[ext_id]}"
        plan.blocked.append(Blocked("add", ext_id, name, reason))
        return
    if vdet is None and ext_id in unknown_library_ids:
        reason = (
            "no Vega library detection has this id. Copy the id from "
            "the library in the Vega UI or from listLibraryDetections"
        )
        plan.blocked.append(Blocked("add", ext_id, name, reason))
        return
    if vdet is None and edits:
        plan.blocked.append(
            Blocked(
                "add",
                ext_id,
                name,
                "this library detection is not in the tenant yet. Commit it with "
                "only id, name, library and state first; change its fields once "
                "it is in the tenant",
            )
        )
        return
    if vdet is None:
        plan.library_adds.append(Planned(ext_id, name, payload))
        return
    fields = library_field_changes(edits, vdet)
    if not is_library(vdet):
        plan.blocked.append(
            Blocked(
                "update" if fields else "set_state",
                ext_id,
                name,
                "the tenant detection with this id is no longer connected to "
                "the Vega library (it was cloned in the UI, or changed before "
                "library customization, which made it your own copy). Remove "
                "'library: true' and give the file the detection's fields; the "
                "next pull does it for you",
            )
        )
        return
    if fields:
        gap = lookback_gap(
            fields.get("frequencyCron", vdet.get("frequencyCron")),
            fields.get("lookBackSeconds", vdet.get("lookBackSeconds")),
        )
        if gap:
            plan.blocked.append(
                Blocked(
                    "override",
                    ext_id,
                    name,
                    f"lookBackSeconds would be shorter than the {gap}s "
                    f"frequencyCron interval, so runs would skip the data "
                    f"between them. Set lookBackSeconds to at least {gap}",
                )
            )
            if vdet.get("state") != payload["state"]:
                plan.library_states.append(Planned(ext_id, name, payload))
            return
        # Only the changed fields go out: the API keeps every field it is sent
        # as an override, even one equal to Vega's value, and that field stops
        # following Vega. The name is never sent for the same reason.
        plan.library_overrides.append(Planned(ext_id, name, {"externalId": ext_id, **fields}))
    if vdet.get("state") != payload["state"]:
        plan.library_states.append(Planned(ext_id, name, payload))
    elif not fields:
        plan.no_op_updates += 1


_LIBRARY_UNORDERED_LISTS = ("mitreTechniques", "references", "deduplicationFields")


def library_field_changes(edits: dict[str, Any], vdet: dict[str, Any]) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    for key, want in edits.items():
        have = vdet.get(key)
        if key in _LIBRARY_UNORDERED_LISTS:
            same = _same_items(want, have)
        elif key in _UPDATE_DIFF_ORDERED_FIELDS:
            same = list(want) == list(have or [])
        elif key == "deduplicationWindowSeconds":
            same = (want or 0) == (have or 0)
        elif key == "frequencyCron":
            same = frequency_equal(want, have)
        elif isinstance(want, str):
            same = want.strip() == (have or "").strip()
        else:
            same = want == have
        if not same:
            changes[key] = want
    return changes


def _has_managed_label(vega_detection: dict[str, Any]) -> bool:
    return any(
        is_managed_label(lbl.get("name") or "")
        for lbl in vega_detection.get("labels") or []
    )


def is_library(vega_detection: dict[str, Any]) -> bool:
    created_by = vega_detection.get("createdBy") or {}
    return created_by.get("principalType") == "vega_library"


def _format_errors(errors: list[dict[str, Any]]) -> str:
    if not errors:
        return "validation failed (no error detail)"
    return "; ".join(f"{e.get('field') or '_'}: {e['message']}" for e in errors)


def _apply_batched(
    kind: ActionKind,
    entries: list[Write],
    api_call: Callable[[list[dict[str, Any]]], dict[str, Any]],
    report: SyncReport,
) -> None:
    for entries_batch in chunks(entries, BATCH_SIZE):
        batch = [e.payload for e in entries_batch]
        try:
            response = api_call(batch)
        except (VegaAPIError, RuntimeError) as e:
            # Prefix marks the failure as a whole-batch transport/API problem,
            # not per-detection validation. Helps readers of the report
            # distinguish "API was down" from "100 rules are broken".
            err = f"batch API error: {e}"
            for entry in entries_batch:
                report.add(ActionResult(kind, entry.external_id, entry.name, False, err))
            continue
        # The API returns one result per requested detection, in request order.
        # Match by position rather than by name: names are not unique across a
        # batch, and an update result echoes back only the name that was sent.
        # Fall back to name matching only if the counts somehow diverge.
        results = response.get("results", [])
        if len(results) == len(batch):
            matched = list(zip(entries_batch, results))
        else:
            by_name = {r.get("name"): r for r in results}
            matched = [(e, by_name.get(e.payload.get("name", e.name))) for e in entries_batch]

        # Each call is a single transaction: unless the whole batch validates,
        # nothing is written. Reporting the valid entries as applied would be a
        # lie, so a rolled-back batch marks them as blocked and points at the
        # detections that caused it. `committed` is non-nullable in the schema,
        # so treat its absence as "assume nothing landed" and say so - a
        # spurious re-run is cheap and idempotent, silent data loss is not.
        summary = response.get("summary") or {}
        committed = bool(summary.get("committed"))
        rejected = [
            e.external_id
            for e, res in matched
            if not (res and res.get("status") == "VALID")
        ]
        if "committed" not in summary:
            rollback_note = (
                "outcome unknown: the API response carried no commit status, "
                "so this detection may or may not have been written. Re-run "
                "the sync to confirm"
            )
        else:
            rollback_note = (
                f"rolled back: not applied because {len(rejected)} other "
                f"detection(s) in the same batch failed validation "
                f"({', '.join(rejected[:5])}"
                f"{', ...' if len(rejected) > 5 else ''})"
            )

        for e, res in matched:
            if res and res.get("status") == "VALID":
                report.add(
                    ActionResult(
                        kind,
                        e.external_id,
                        e.name,
                        committed,
                        None if committed else rollback_note,
                        object_id=(res.get("detection") or {}).get("id"),
                    )
                )
            else:
                err = (
                    _format_errors(res.get("errors") or [])
                    if res
                    else f"missing result for {e.name!r}"
                )
                report.add(ActionResult(kind, e.external_id, e.name, False, err))


def _apply_library(
    client: VegaClient, plan: DetectionPlan, report: SyncReport
) -> None:
    by_state: dict[str, list[tuple[ActionKind, Write]]] = {}
    for kind, entries in (("add", plan.library_adds), ("set_state", plan.library_states)):
        for entry in entries:
            by_state.setdefault(entry.payload["state"], []).append((kind, entry))

    for state, entries in by_state.items():
        for batch in chunks(entries, BATCH_SIZE):
            ids = [e.external_id for _, e in batch]
            try:
                response = client.set_library_detections_state(ids, state)
            except (VegaAPIError, RuntimeError) as e:
                for kind, entry in batch:
                    report.add(
                        ActionResult(
                            kind, entry.external_id, entry.name, False,
                            f"batch API error: {e}",
                        )
                    )
                continue
            results = {
                r.get("libraryDetectionId"): r for r in response.get("results") or []
            }
            errors: dict[int, dict[str, Any]] = {}
            for err in response.get("userErrors") or []:
                path = err.get("path") or []
                if path and str(path[-1]).isdigit():
                    errors[int(path[-1])] = err
            for i, (kind, entry) in enumerate(batch):
                res = results.get(entry.external_id) or {}
                if res.get("status") in ("ADDED", "UPDATED", "UNCHANGED"):
                    report.add(
                        ActionResult(
                            kind, entry.external_id, entry.name, True,
                            object_id=(res.get("detection") or {}).get("id"),
                        )
                    )
                    continue
                err = errors.get(i)
                message = (
                    f"{err.get('code')}: {err.get('message')}"
                    if err
                    else f"library detection not set to {state} "
                    f"(status {res.get('status') or 'missing'})"
                )
                report.add(
                    ActionResult(kind, entry.external_id, entry.name, False, message)
                )


def _apply_overrides(client: VegaClient, entries: list[Write], report: SyncReport) -> None:
    # Library detections are saved one at a time, so each override is its own
    # call and its own result. On a tenant without library customization the
    # same update makes the rule the organization's own copy for good, and the
    # public API can't tell DaC beforehand, so the first copy stops the rest.
    for i, entry in enumerate(entries):
        try:
            response = client.update_detections([entry.payload])
        except (VegaAPIError, RuntimeError) as e:
            report.add(ActionResult("override", entry.external_id, entry.name, False, f"API error: {e}"))
            continue
        res = (response.get("results") or [{}])[0]
        detection = res.get("detection") or {}
        if res.get("status") != "VALID":
            report.add(ActionResult("override", entry.external_id, entry.name, False, _format_errors(res.get("errors") or [])))
            continue
        if (detection.get("createdBy") or {}).get("principalType") not in (None, "vega_library"):
            report.add(
                ActionResult(
                    "override", entry.external_id, entry.name, False,
                    "this tenant doesn't have library customization, so the change "
                    "made the rule your own copy, which no longer gets Vega's "
                    "updates. No more overrides were sent; ask Vega to turn on "
                    "library customization",
                    object_id=detection.get("id"),
                )
            )
            for rest in entries[i + 1 :]:
                report.add(
                    ActionResult(
                        "override", rest.external_id, rest.name, False,
                        "not sent: an earlier override made a rule your own copy "
                        "(no library customization on this tenant)",
                    )
                )
            return
        report.add(ActionResult("override", entry.external_id, entry.name, True, object_id=detection.get("id")))


def execute_plan(
    client: VegaClient, plan: DetectionPlan, skip_deletes: bool = False
) -> SyncReport:
    report = SyncReport()
    _apply_batched("create", plan.creates, client.create_detections, report)
    _apply_batched("update", plan.updates, client.update_detections, report)
    _apply_library(client, plan, report)
    _apply_overrides(client, plan.library_overrides, report)

    if not skip_deletes:
        for entry in plan.deletes:
            try:
                client.delete_detection(entry.payload)
                report.add(
                    ActionResult("delete", entry.external_id, entry.name, True)
                )
            except (VegaAPIError, RuntimeError) as e:
                report.add(
                    ActionResult(
                        "delete", entry.external_id, entry.name, False, str(e)
                    )
                )

    return report


def unlabelled_detections(
    vega_detections: list[dict[str, Any]], managed_ids: set[str]
) -> list[dict[str, Any]]:
    return [
        d
        for d in vega_detections
        if d.get("externalId") in managed_ids
        and not _has_managed_label(d)
    ]


def label_managed_detections(
    managed_ids: set[str],
    vega_detections: list[dict[str, Any]],
    report: SyncReport,
    client: VegaClient,
    label: ManagedLabel,
) -> None:
    missing = unlabelled_detections(vega_detections, managed_ids)
    targets = {d["id"]: (d["externalId"], d.get("name") or d["externalId"]) for d in missing}
    targets |= {
        r.object_id: (r.external_id, r.name)
        for r in report.results
        if r.success and r.kind in ("create", "add") and r.object_id
    }
    if not targets:
        return
    try:
        label_id = label.id()
    except (VegaAPIError, RuntimeError) as e:
        report.errors.append(
            f"detections: could not add the '{MANAGED_LABEL}' label: {e}"
        )
        return

    for batch in chunks(list(targets.items()), MODIFY_LABELS_MAX):
        try:
            client.attach_detection_labels([i for i, _ in batch], [label_id])
            error = None
        except (VegaAPIError, RuntimeError) as e:
            error = f"could not add the '{MANAGED_LABEL}' label: {e}"
        for _, (external_id, name) in batch:
            report.add(ActionResult("label", external_id, name, error is None, error))
