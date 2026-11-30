"""Translate the customer YAML schema to Vega API payloads.

Mapping:
  id     -> externalId
  query  -> cells: [{ name: "trigger", query, trigger: true }]
  cells  -> cells (or `detectionCells` alias)
  state  -> DetectionState enum value
  severity -> DetectionSeverity enum value (accepts int 1-4 or LOW|MEDIUM|HIGH|CRITICAL)
  mode   -> DetectionMode enum value (alert|evidence|monitor, defaults to alert)
  skillIds -> skillIds, the triage/investigation skills attached to the detection
  isAlwaysEscalatedToIncident, webhookIds -> same name, sent only when the
    YAML sets them (absent = managed in the Vega UI)

Omitted fields:
  mitreTactics    : derived server-side from mitreTechniques.
  dataSourcesIds  : derived from the KQL table selector.
  tags            : UI-managed.

Validation here mirrors the server's own rules (see consts.py) so a bad value
fails the PR check rather than the post-merge sync, where it would roll back
every other detection in the same batch.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable

from .consts import (
    ACTOR_TARGET_FIELDS_MAX,
    DEDUPLICATION_WINDOW_SECONDS_MAX,
    DEFAULT_STATE,
    DEFAULT_MODE,
    FREQUENCY_INTERVAL_SECONDS_MAX,
    FREQUENCY_INTERVAL_SECONDS_MIN,
    GROUPING_THRESHOLD_MAX,
    GROUPING_THRESHOLD_MIN,
    LOOKBACK_SECONDS_MAX,
    MANDATORY_FIELDS,
    NAME_MAX_LEN,
    REMOVED_FIELDS,
    SEVERITY_MAP,
    INVESTIGATION_CELL_SKILLS_MAX,
    INVESTIGATION_INSTRUCTIONS_MAX_CHARS,
    SKILL_IDS_MAX,
    TRIAGE_CELL_SKILLS_MAX,
    TRIAGE_INSTRUCTIONS_MAX_BYTES,
    WEBHOOK_IDS_MAX,
    UNCLEARABLE_TEXT_FIELDS,
    VALID_STATES,
    VALID_MODES,
    DetectionMode,
    DetectionState,
)

# externalId regex: ^[a-z0-9][a-z0-9._-]{0,127}$ (max 128 chars).
_EXTERNAL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
# Cell names become notebook cell names and are referenced from KQL as
# `@Name`. The API restricts them to this set when a detection is *created*
# and does not re-check on update, so detections predating the rule keep
# names with other characters and stay editable. Hence a warning, not a
# rejection: the linter cannot tell a create from an update without the
# tenant, and blocking would make those detections unmanageable here.
_CELL_NAME_RE = re.compile(r"^[A-Za-z0-9 _-]+$")
_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
# Fixed-interval shorthand accepted by the scheduler: hours and/or minutes,
# hours first ("5m", "1h", "1h30m"). Seconds and days are NOT units here -
# "30s" and "2d" are rejected as cron expressions further down.
_FIXED_INTERVAL_RE = re.compile(r"^(?:(\d+)h)?(?:(\d+)m)?$")
# `@every <duration>` is handled by the cron parser, which accepts Go duration
# syntax. Only the units that can appear in a detection schedule are listed.
_EVERY_DURATION_RE = re.compile(
    r"^@every\s+(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$", re.IGNORECASE
)


def _severity_to_enum(value: Any) -> str:
    key = value.lower() if isinstance(value, str) else value
    if key in SEVERITY_MAP:
        return SEVERITY_MAP[key]
    raise ValueError(
        f"invalid severity {value!r}: must be 1-4 or LOW|MEDIUM|HIGH|CRITICAL"
    )


def _state_to_enum(value: Any) -> DetectionState:
    if value is None:
        return DEFAULT_STATE
    upper = str(value).upper().replace("-", "_")
    if upper == "TEST":
        upper = "TEST_MODE"
    if upper not in VALID_STATES:
        raise ValueError(
            f"invalid state {value!r}: must be enabled|disabled|test_mode"
        )
    return DetectionState(upper)


def _mode_to_enum(value: Any) -> DetectionMode:
    if value is None:
        return DEFAULT_MODE
    upper = str(value).strip().upper()
    if upper not in VALID_MODES:
        raise ValueError(
            f"invalid mode {value!r}: must be alert|evidence|monitor"
        )
    return DetectionMode(upper)


def _ensure_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def map_skill_ids(values: Iterable[Any], to_id: Callable[[str], str]) -> list[str]:
    out: list[str] = []
    for value in values:
        mapped = to_id(str(value).strip())
        if mapped not in out:
            out.append(mapped)
    return out


def cells_key(detection: dict[str, Any]) -> str | None:
    return next((k for k in ("cells", "detectionCells") if isinstance(detection.get(k), list)), None)


def _resolve_cells_field(detection: dict[str, Any]) -> list | None:
    """Return the cells list from either `cells` or `detectionCells` alias."""
    for key in ("cells", "detectionCells"):
        if (value := detection.get(key)) and isinstance(value, list):
            return value
    return None


def _reject_removed_fields(detection: dict[str, Any], ext_id: str) -> None:
    for removed, guidance in REMOVED_FIELDS.items():
        if removed in detection:
            raise ValueError(
                f"{ext_id}: '{removed}' is no longer accepted by the "
                f"detection API. {guidance}"
            )


def frequency_interval_seconds(frequency: str) -> int | None:
    """Interval between two runs, or None when it cannot be derived locally.

    Mirrors the server: a bare `<N>h<N>m` shorthand and `@every <duration>` are
    resolvable here; standard 5-field cron expressions and named macros need a
    cron parser, so those return None and skip the interval-derived checks.
    """
    frequency = frequency.strip()
    if not frequency:
        return None

    for pattern, units in (
        (_FIXED_INTERVAL_RE, (3600, 60)),
        (_EVERY_DURATION_RE, (3600, 60, 1)),
    ):
        match = pattern.match(frequency)
        if match is None or not any(match.groups()):
            continue
        return sum(
            int(value) * unit
            for value, unit in zip(match.groups(), units)
            if value is not None
        )
    return None


def lookback_gap(frequency: str | None, lookback: Any) -> int | None:
    interval = frequency_interval_seconds(frequency) if frequency else None
    if interval and isinstance(lookback, int) and lookback < interval:
        return interval
    return None


def _validate_frequency(frequency: str, ext_id: str) -> int | None:
    """Validate the schedule and return its interval in seconds when known."""
    is_fixed = bool(_FIXED_INTERVAL_RE.match(frequency)) and frequency != ""
    is_cron_like = frequency.startswith("@") or len(frequency.split()) == 5
    if not (is_fixed or is_cron_like):
        raise ValueError(
            f"{ext_id}: 'frequencyCron' must be an hour/minute interval "
            f"(e.g. '5m', '1h', '1h30m'), a 5-field cron expression, or an "
            f"@-macro (e.g. '@every 90m', '@daily'). Seconds and days are not "
            f"interval units - use '2m' rather than '120s' and '24h' rather "
            f"than '1d' (got {frequency!r})"
        )

    interval = frequency_interval_seconds(frequency)
    if interval is None:
        return None
    if not (
        FREQUENCY_INTERVAL_SECONDS_MIN
        <= interval
        <= FREQUENCY_INTERVAL_SECONDS_MAX
    ):
        raise ValueError(
            f"{ext_id}: 'frequencyCron' interval is {interval}s; must be "
            f"between {FREQUENCY_INTERVAL_SECONDS_MIN}s and "
            f"{FREQUENCY_INTERVAL_SECONDS_MAX}s"
        )
    return interval


def _validate_lookback(value: Any, interval: int | None, ext_id: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(
            f"{ext_id}: 'lookBackSeconds' must be an integer number of "
            f"seconds (got {value!r})"
        )
    # A lookback shorter than the schedule leaves gaps between runs, so the
    # server rejects it outright.
    if not (interval or 1) <= value <= LOOKBACK_SECONDS_MAX:
        floor_hint = f"the {interval}s 'frequencyCron' interval" if interval else "1 second"
        raise ValueError(
            f"{ext_id}: 'lookBackSeconds' must be >= {floor_hint} and <= "
            f"{LOOKBACK_SECONDS_MAX} (got {value})"
        )
    return value


def _validate_grouping(detection: dict[str, Any], ext_id: str) -> None:
    """Check burst-protection settings.

    `groupingField` and `groupingThreshold` are independent: the threshold also
    governs the runs with no grouping field, where exceeding it rolls the whole
    run into a single alert instead of one alert per row.
    """
    grouping_field = detection.get("groupingField")
    if grouping_field is not None and (
        not isinstance(grouping_field, str) or not grouping_field.strip()
    ):
        raise ValueError(
            f"{ext_id}: 'groupingField' must be a non-empty string "
            f"(a normalized field name)"
        )
    threshold = detection.get("groupingThreshold")
    if threshold is not None and (
        not isinstance(threshold, int)
        or isinstance(threshold, bool)
        or not GROUPING_THRESHOLD_MIN <= threshold <= GROUPING_THRESHOLD_MAX
    ):
        raise ValueError(
            f"{ext_id}: 'groupingThreshold' must be an integer between "
            f"{GROUPING_THRESHOLD_MIN} and {GROUPING_THRESHOLD_MAX} "
            f"(got {threshold!r})"
        )


def _validate_entity_fields(detection: dict[str, Any], ext_id: str) -> None:
    for field in ("actorFields", "targetFields"):
        values = _ensure_list(detection.get(field))
        if len(values) > ACTOR_TARGET_FIELDS_MAX:
            raise ValueError(
                f"{ext_id}: '{field}' accepts at most "
                f"{ACTOR_TARGET_FIELDS_MAX} entries (got {len(values)})"
            )
        for i, value in enumerate(values):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"{ext_id}: '{field}[{i}]' must be a non-empty string "
                    f"(a normalized field name)"
                )


def _validate_skill_ids(detection: dict[str, Any], ext_id: str) -> None:
    values = _ensure_list(detection.get("skillIds"))
    if len(values) > SKILL_IDS_MAX:
        raise ValueError(
            f"{ext_id}: 'skillIds' accepts at most {SKILL_IDS_MAX} entries "
            f"(got {len(values)})"
        )
    seen: set[str] = set()
    for i, value in enumerate(values):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"{ext_id}: 'skillIds[{i}]' must be a non-empty string "
                f"(a skill ID from the Vega skills library)"
            )
        if value in seen:
            raise ValueError(f"{ext_id}: 'skillIds[{i}]' {value!r} is duplicated")
        seen.add(value)


def _validate_escalation(
    detection: dict[str, Any], mode: DetectionMode, ext_id: str
) -> None:
    value = detection.get("isAlwaysEscalatedToIncident")
    if value is None:
        return
    if not isinstance(value, bool):
        raise ValueError(
            f"{ext_id}: 'isAlwaysEscalatedToIncident' must be true or false "
            f"(got {value!r})"
        )
    if value and mode != DetectionMode.ALERT:
        raise ValueError(
            f"{ext_id}: 'isAlwaysEscalatedToIncident: true' is only allowed "
            f"in alert mode (mode is {mode.value.lower()})"
        )


def _validate_skills_mode(
    detection: dict[str, Any], mode: DetectionMode, ext_id: str
) -> None:
    if mode != DetectionMode.ALERT and _ensure_list(detection.get("skillIds")):
        raise ValueError(
            f"{ext_id}: 'skillIds' must be empty in {mode.value.lower()} mode; "
            f"Vega attaches skills only to alert detections"
        )


def _webhook_ids(detection: dict[str, Any], ext_id: str) -> list[str] | None:
    if detection.get("webhookIds") is None:
        return None
    values = _ensure_list(detection.get("webhookIds"))
    if len(values) > WEBHOOK_IDS_MAX:
        raise ValueError(
            f"{ext_id}: 'webhookIds' accepts at most {WEBHOOK_IDS_MAX} "
            f"entries (got {len(values)})"
        )
    ids: list[str] = []
    for i, value in enumerate(values):
        if not isinstance(value, str) or not _UUID_RE.match(value.strip()):
            raise ValueError(
                f"{ext_id}: 'webhookIds[{i}]' must be the UUID of a Webhook "
                f"connector (got {value!r})"
            )
        webhook_id = value.strip().lower()
        if webhook_id in ids:
            raise ValueError(
                f"{ext_id}: 'webhookIds[{i}]' {value!r} is duplicated"
            )
        ids.append(webhook_id)
    return ids


def _validate_mitre_techniques(detection: dict[str, Any], ext_id: str) -> None:
    for i, value in enumerate(_ensure_list(detection.get("mitreTechniques"))):
        if not isinstance(value, str) or not _MITRE_TECHNIQUE_RE.match(value):
            raise ValueError(
                f"{ext_id}: 'mitreTechniques[{i}]' must look like 'T1078' or "
                f"'T1078.004' (got {value!r})"
            )


def _validate_deduplication_window(value: Any, ext_id: str) -> int:
    if value is None:
        return 0
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(
            f"{ext_id}: 'deduplicationWindowSeconds' must be an integer "
            f"number of seconds (got {value!r})"
        )
    if not 0 <= value <= DEDUPLICATION_WINDOW_SECONDS_MAX:
        raise ValueError(
            f"{ext_id}: 'deduplicationWindowSeconds' must be between 0 and "
            f"{DEDUPLICATION_WINDOW_SECONDS_MAX} (24 hours), got {value}"
        )
    return value


def _require_nonempty_string(
    detection: dict[str, Any], field: str, where: str | None = None
) -> str:
    value = detection.get(field)
    where = where or detection.get("id", "<no id>")
    if value is None:
        raise ValueError(f"{where}: missing required field '{field}'")
    if not isinstance(value, str):
        raise ValueError(f"{where}: '{field}' must be a string, got {type(value).__name__}")
    if not value.strip():
        raise ValueError(f"{where}: '{field}' must be a non-empty string")
    return value


def detection_skill_ids(
    top_level: list[Any], cells: list[dict[str, Any]], mode: DetectionMode
) -> list[str]:
    # The API rejects an update whose skillIds leave out a skill of the TRIAGE
    # cell, and the list replaces the detection's skills. A file lists a skill
    # on its cell only, so the triage cell's skills are added here. Investigation
    # skills stay on their cell.
    out = [str(s).strip() for s in top_level]
    if mode != DetectionMode.ALERT:
        return out
    for cell in cells:
        if cell_type(cell) != "TRIAGE":
            continue
        for skill in cell.get("skillIds") or []:
            if skill not in out:
                out.append(skill)
    return out


def _merged_skill_ids(
    detection: dict[str, Any], cells: list[dict[str, Any]], mode: DetectionMode, ext_id: str
) -> list[str]:
    merged = detection_skill_ids(_ensure_list(detection.get("skillIds")), cells, mode)
    if len(merged) > SKILL_IDS_MAX:
        raise ValueError(
            f"{ext_id}: 'skillIds' and the triage cell's skillIds together name "
            f"{len(merged)} skills; a detection takes at most {SKILL_IDS_MAX}"
        )
    return merged


CELL_TYPES: tuple[str, ...] = ("QUERY", "TRIAGE", "INVESTIGATION")
CONTEXT_CELL_TYPES: frozenset[str] = frozenset({"TRIAGE", "INVESTIGATION"})


def cell_type(cell: dict[str, Any]) -> str:
    return str(cell.get("type") or "QUERY").strip().upper()


def _cell_skill_ids(cell: dict[str, Any], label: str, cap: int, ext_id: str) -> list[str]:
    values = cell.get("skillIds")
    if values is None:
        return []
    if not isinstance(values, list):
        raise ValueError(f"{ext_id}: {label}.skillIds must be a list")
    if len(values) > cap:
        raise ValueError(
            f"{ext_id}: {label}.skillIds accepts at most {cap} entries (got {len(values)})"
        )
    out: list[str] = []
    for j, value in enumerate(values):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{ext_id}: {label}.skillIds[{j}] must be a non-empty string")
        if value.strip() in out:
            raise ValueError(f"{ext_id}: {label}.skillIds[{j}] {value!r} is duplicated")
        out.append(value.strip())
    return out


def _context_cell(
    cell: dict[str, Any], kind: str, label: str, mode: DetectionMode, ext_id: str
) -> dict[str, Any]:
    if str(cell.get("query") or "").strip():
        raise ValueError(f"{ext_id}: {label} is a {kind.lower()} cell and cannot have a query")
    if cell.get("trigger"):
        raise ValueError(f"{ext_id}: {label} is a {kind.lower()} cell; the trigger must be a query cell")
    if not context_cell_allowed(kind, mode):
        if kind == "TRIAGE":
            raise ValueError(
                f"{ext_id}: {label}: a triage cell is only allowed in alert mode "
                f"(mode is {mode.value.lower()})"
            )
        raise ValueError(f"{ext_id}: {label}: an investigation cell is not allowed in monitor mode")
    instructions = cell.get("instructions")
    if instructions is not None and not isinstance(instructions, str):
        raise ValueError(f"{ext_id}: {label}.instructions must be a string")
    instructions = instructions or ""
    if kind == "TRIAGE" and len(instructions.encode("utf-8")) > TRIAGE_INSTRUCTIONS_MAX_BYTES:
        raise ValueError(
            f"{ext_id}: {label}.instructions must be at most "
            f"{TRIAGE_INSTRUCTIONS_MAX_BYTES // 1024} KB"
        )
    if kind == "INVESTIGATION" and len(instructions) > INVESTIGATION_INSTRUCTIONS_MAX_CHARS:
        raise ValueError(
            f"{ext_id}: {label}.instructions must be at most "
            f"{INVESTIGATION_INSTRUCTIONS_MAX_CHARS} characters"
        )
    cap = TRIAGE_CELL_SKILLS_MAX if kind == "TRIAGE" else INVESTIGATION_CELL_SKILLS_MAX
    skill_ids = _cell_skill_ids(cell, label, cap, ext_id)
    if kind == "INVESTIGATION" and not skill_ids and not instructions.strip():
        raise ValueError(f"{ext_id}: {label}: an investigation cell needs skillIds, instructions or both")
    return context_cell_payload(cell["name"], kind, instructions, skill_ids)


def context_cell_allowed(kind: str, mode: DetectionMode) -> bool:
    if kind == "TRIAGE":
        return mode == DetectionMode.ALERT
    if kind == "INVESTIGATION":
        return mode != DetectionMode.MONITOR
    return True


def context_cell_payload(
    name: str, kind: str, instructions: str | None, skill_ids: list[str] | None
) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "query": "", "trigger": False, "type": kind}
    if instructions:
        out["instructions"] = instructions
    if skill_ids:
        out["skillIds"] = list(skill_ids)
    return out


def _build_cells(
    detection: dict[str, Any], ext_id: str, mode: DetectionMode
) -> list[dict[str, Any]]:
    has_query = bool(detection.get("query"))
    cells_list = _resolve_cells_field(detection)
    has_cells = cells_list is not None

    if has_query and has_cells:
        raise ValueError(
            f"{ext_id}: provide either 'query' (single-cell) OR 'cells' "
            f"(multi-cell), not both"
        )
    if not has_query and not has_cells:
        raise ValueError(
            f"{ext_id}: missing required field 'query' "
            f"(or 'cells' for multi-cell detections)"
        )

    if has_query:
        query_text = _require_nonempty_string(detection, "query")
        return [{"name": "trigger", "query": query_text, "trigger": True}]

    out: list[dict[str, Any]] = []
    trigger_count = 0
    seen_names: set[str] = set()
    for i, cell in enumerate(cells_list):
        if not isinstance(cell, dict):
            raise ValueError(
                f"{ext_id}: cells[{i}] must be a mapping with name/query"
            )
        name = cell.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(
                f"{ext_id}: cells[{i}].name is required and must be non-empty"
            )
        if name in seen_names:
            raise ValueError(
                f"{ext_id}: cells[{i}].name {name!r} is duplicated"
            )
        seen_names.add(name)
        kind = cell_type(cell)
        if kind not in CELL_TYPES:
            raise ValueError(
                f"{ext_id}: cells[{i}].type {cell.get('type')!r} must be "
                f"query, triage or investigation"
            )
        if kind in CONTEXT_CELL_TYPES:
            if any(cell_type(c) == kind for c in out):
                raise ValueError(f"{ext_id}: at most one {kind.lower()} cell per detection")
            out.append(_context_cell(cell, kind, f"cells[{i}]", mode, ext_id))
            continue
        if cell.get("instructions") is not None or cell.get("skillIds") is not None:
            raise ValueError(
                f"{ext_id}: cells[{i}] is a query cell; instructions and skillIds "
                f"belong on a triage or investigation cell"
            )
        cell_query = cell.get("query")
        if not isinstance(cell_query, str) or not cell_query.strip():
            raise ValueError(
                f"{ext_id}: cells[{i}].query is required and must be non-empty"
            )
        is_trigger = bool(cell.get("trigger", False))
        if is_trigger:
            trigger_count += 1
        out.append({"name": name, "query": cell_query, "trigger": is_trigger})

    if trigger_count != 1:
        raise ValueError(
            f"{ext_id}: exactly one cell must have 'trigger: true' "
            f"(got {trigger_count})"
        )
    return out


def yaml_to_create_input(detection: dict[str, Any]) -> dict[str, Any]:
    for field in MANDATORY_FIELDS:
        if field not in detection or detection[field] in (None, ""):
            raise ValueError(
                f"{detection.get('id', '<no id>')}: missing required field "
                f"'{field}'"
            )

    ext_id = str(detection["id"]).strip()
    if not _EXTERNAL_ID_RE.match(ext_id):
        # An uppercase UUID is the common way to land here: `uuidgen` on macOS
        # emits one, and the difference is easy to miss when scanning hex.
        hint = ""
        if _EXTERNAL_ID_RE.match(ext_id.lower()):
            hint = (
                f" It only differs by case - use '{ext_id.lower()}'. "
                f"Note that macOS 'uuidgen' returns an uppercase v4 UUID; "
                f"see the README for a v7 generator."
            )
        raise ValueError(
            f"{ext_id}: 'id' must match ^[a-z0-9][a-z0-9._-]{{0,127}}$ "
            f"(lowercase, alphanumeric + . _ -, 1-128 chars). "
            f"Recommend a UUID v7.{hint}"
        )

    _reject_removed_fields(detection, ext_id)

    name = _require_nonempty_string(detection, "name")
    if len(name) > NAME_MAX_LEN:
        raise ValueError(
            f"{ext_id}: 'name' must be 1-{NAME_MAX_LEN} characters "
            f"(got {len(name)})"
        )

    cells = _build_cells(detection, ext_id, _mode_to_enum(detection.get("mode")))
    frequency = _require_nonempty_string(detection, "frequencyCron").strip()
    interval = _validate_frequency(frequency, ext_id)

    lookback_raw = _validate_lookback(detection["lookBackSeconds"], interval, ext_id)

    _validate_mitre_techniques(detection, ext_id)
    _validate_entity_fields(detection, ext_id)
    _validate_skill_ids(detection, ext_id)
    _validate_grouping(detection, ext_id)
    mode = _mode_to_enum(detection.get("mode"))
    _validate_escalation(detection, mode, ext_id)
    _validate_skills_mode(detection, mode, ext_id)
    webhook_ids = _webhook_ids(detection, ext_id)

    payload = {
        "externalId": ext_id,
        "name": name,
        "severity": _severity_to_enum(detection["severity"]),
        "frequencyCron": frequency,
        "lookBackSeconds": lookback_raw,
        "mode": mode.value,
        "state": _state_to_enum(detection.get("state")).value,
        "mitreTechniques": _ensure_list(detection.get("mitreTechniques")),
        "logicDescription": detection.get("logicDescription") or "",
        "attackScenario": detection.get("attackScenario") or "",
        "references": _ensure_list(detection.get("references")),
        "deduplicationFields": _ensure_list(
            detection.get("deduplicationFields")
        ),
        "deduplicationWindowSeconds": _validate_deduplication_window(
            detection.get("deduplicationWindowSeconds"), ext_id
        ),
        "actorFields": _ensure_list(detection.get("actorFields")),
        "targetFields": _ensure_list(detection.get("targetFields")),
        "skillIds": _merged_skill_ids(detection, cells, mode, ext_id),
        "cells": cells,
    }
    # Both grouping fields are omitted unless the YAML sets them. The API reads
    # an absent value as "leave unchanged" and cannot tell it apart from an
    # explicit null, so there is no payload that clears them - see
    # docs/fields.md.
    if detection.get("groupingField") is not None:
        payload["groupingField"] = detection["groupingField"].strip()
    if detection.get("groupingThreshold") is not None:
        payload["groupingThreshold"] = detection["groupingThreshold"]
    # Absent means the Vega UI owns the setting, so nothing is sent and the
    # tenant value stays. Outside alert mode Vega allows only false and rejects
    # a mode switch while the switch is still on, so false is sent there.
    escalate = detection.get("isAlwaysEscalatedToIncident")
    if escalate is not None:
        payload["isAlwaysEscalatedToIncident"] = escalate
    elif mode != DetectionMode.ALERT:
        payload["isAlwaysEscalatedToIncident"] = False
    if webhook_ids is not None:
        payload["webhookIds"] = webhook_ids
    return payload


LIBRARY_KEYS: frozenset[str] = frozenset({"id", "name", "library", "state"})
# Fields a library file may change. On a tenant without library customization
# the API turns the detection into the organization's own copy on the first
# such change, which stops Vega's updates for it.
LIBRARY_EDIT_KEYS: tuple[str, ...] = (
    "severity",
    "mitreTechniques",
    "references",
    "deduplicationFields",
    "deduplicationWindowSeconds",
    "actorFields",
    "targetFields",
    "logicDescription",
    "attackScenario",
    "frequencyCron",
    "lookBackSeconds",
)


def is_library_file(detection: dict[str, Any]) -> bool:
    return "library" in detection and detection["library"] is not False


def library_state_input(detection: dict[str, Any]) -> dict[str, Any]:
    ext_id = str(detection.get("id") or "").strip()
    where = ext_id or "<no id>"
    if detection["library"] is not True:
        raise ValueError(
            f"{where}: 'library' must be true. Remove the key for a detection "
            f"written in this repository"
        )
    if not ext_id:
        raise ValueError(f"{where}: missing required field 'id'")
    if not _UUID_RE.match(ext_id) or ext_id != ext_id.lower():
        raise ValueError(
            f"{where}: 'id' of a library detection must be its id in the Vega "
            f"library, a lowercase UUID"
        )
    extra = sorted(str(k) for k in set(detection) - LIBRARY_KEYS - set(LIBRARY_EDIT_KEYS))
    if extra:
        raise ValueError(
            f"{where}: {', '.join(repr(k) for k in extra)} cannot be set in a "
            f"Vega library detection file. It takes 'state' and these fields: "
            f"{', '.join(LIBRARY_EDIT_KEYS)}, which are saved as your overrides "
            f"while the rule stays connected to the library. Vega's query and "
            f"cells can't be changed while it is connected: clone the rule in the "
            f"Vega UI, and the next pull writes the clone as your own detection"
        )
    if detection.get("state") is None:
        raise ValueError(f"{where}: missing required field 'state'")
    name = detection.get("name")
    if name is not None and (not isinstance(name, str) or not name.strip()):
        raise ValueError(f"{where}: 'name' must be a non-empty string")
    return {
        "libraryDetectionId": ext_id,
        "name": (name or ext_id).strip(),
        "state": _state_to_enum(detection["state"]).value,
        "edits": _library_edits(detection, where),
    }


def _library_edits(detection: dict[str, Any], where: str) -> dict[str, Any]:
    edits: dict[str, Any] = {}
    if "severity" in detection:
        edits["severity"] = _severity_to_enum(detection["severity"])
    _validate_mitre_techniques(detection, where)
    _validate_entity_fields(detection, where)
    for key in ("mitreTechniques", "references", "deduplicationFields", "actorFields", "targetFields"):
        if key in detection:
            edits[key] = _ensure_list(detection[key])
    if "deduplicationWindowSeconds" in detection:
        edits["deduplicationWindowSeconds"] = _validate_deduplication_window(
            detection["deduplicationWindowSeconds"], where
        )
    for key in ("logicDescription", "attackScenario"):
        if key in detection:
            edits[key] = _require_nonempty_string(detection, key, where)
    interval = None
    if "frequencyCron" in detection:
        frequency = _require_nonempty_string(detection, "frequencyCron", where).strip()
        interval = _validate_frequency(frequency, where)
        edits["frequencyCron"] = frequency
    if "lookBackSeconds" in detection:
        edits["lookBackSeconds"] = _validate_lookback(detection["lookBackSeconds"], interval, where)
    return edits


def validate_detection_file(detection: dict[str, Any]) -> None:
    if is_library_file(detection):
        library_state_input(detection)
    else:
        yaml_to_create_input(detection)


def create_only_warnings(detection: dict[str, Any]) -> list[str]:
    """Rules the API applies to new detections but not to updates.

    Reported as warnings because the linter has no tenant access and cannot
    tell which of the two a given YAML will become. Ignoring one on a brand
    new detection costs the whole sync batch, since a rejected create rolls
    back every detection sent with it.
    """
    warnings: list[str] = []
    if is_library_file(detection):
        changed = [k for k in LIBRARY_EDIT_KEYS if k in detection]
        if changed:
            warnings.append(
                f"this file sets fields on a Vega library detection ({', '.join(changed)}). "
                f"A value that differs from the detection in Vega is saved as your "
                f"override when merged: the rule stays connected to the library, and "
                f"that field keeps your value instead of Vega's updates; a list "
                f"replaces Vega's whole list. Removing it "
                f"from the file later does not undo that; reset it in the Vega UI. "
                f"On a tenant without library customization, the same change makes "
                f"the rule your own copy instead. The sync dry run lists it under "
                f"'override library fields'"
            )
        return warnings
    cells = _resolve_cells_field(detection) or []
    for i, cell in enumerate(cells):
        name = cell.get("name") if isinstance(cell, dict) else None
        if isinstance(name, str) and name and not _CELL_NAME_RE.match(name):
            warnings.append(
                f"cells[{i}].name {name!r} contains characters the API "
                f"rejects when creating a detection (allowed: letters, "
                f"digits, spaces, '_' and '-'). Fine if this detection "
                f"already exists in the tenant; it will fail the sync if it "
                f"is new"
            )
    return warnings


def yaml_to_update_input(detection: dict[str, Any]) -> dict[str, Any]:
    payload = yaml_to_create_input(detection)
    # updateDetections rejects an empty description, while createDetections
    # requires the key, so an omitted description is sent empty on create and
    # left out on update, where it keeps the tenant value.
    for key in UNCLEARABLE_TEXT_FIELDS:
        if not payload[key]:
            del payload[key]
    return payload
