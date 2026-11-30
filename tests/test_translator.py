from __future__ import annotations

import pytest
import yaml

from scripts.pr_validate import schema_check
from scripts.translator import (
    create_only_warnings,
    library_state_input,
    validate_detection_file,
    yaml_to_create_input,
    yaml_to_update_input,
)

from .conftest import LIBRARY_ID, LIBRARY_NAME, make_library_yaml, make_yaml


def test_create_payload_sends_mode_and_skill_ids_not_type():
    payload = yaml_to_create_input(make_yaml())
    assert payload["mode"] == "ALERT"
    assert payload["skillIds"] == []
    assert "type" not in payload


@pytest.mark.parametrize(
    ("value", "expected"),
    [("alert", "ALERT"), ("Evidence", "EVIDENCE"), ("MONITOR", "MONITOR"), (None, "ALERT")],
)
def test_mode_values(value, expected):
    yaml_doc = make_yaml()
    if value is not None:
        yaml_doc["mode"] = value
    assert yaml_to_create_input(yaml_doc)["mode"] == expected
    assert yaml_to_update_input(yaml_doc)["mode"] == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("enabled", "ENABLED"), ("disabled", "DISABLED"), ("test_mode", "TEST_MODE"), ("test", "TEST_MODE")],
)
def test_state_is_sent_on_create_and_update(value, expected):
    yaml_doc = make_yaml(state=value)
    assert yaml_to_create_input(yaml_doc)["state"] == expected
    assert yaml_to_update_input(yaml_doc)["state"] == expected


@pytest.mark.parametrize("value", ["signal", "finding", "", 3])
def test_invalid_mode_is_rejected(value):
    with pytest.raises(ValueError, match="invalid mode"):
        yaml_to_create_input(make_yaml(mode=value))


def test_stale_type_key_is_rejected_with_guidance():
    with pytest.raises(ValueError, match="'type' is no longer accepted.*'mode'"):
        yaml_to_create_input(make_yaml(type="alert"))


def test_skill_ids_are_sent_as_given():
    ids = ["019e4c2b-7a10-7d3e-9c1f-2b6a8e0f4d11", "019e4c2b-7a10-7d3e-9c1f-2b6a8e0f4d12"]
    assert yaml_to_create_input(make_yaml(skillIds=ids))["skillIds"] == ids
    assert yaml_to_update_input(make_yaml(skillIds=ids))["skillIds"] == ids


@pytest.mark.parametrize(
    ("skill_ids", "message"),
    [
        (["a", "a"], "duplicated"),
        ([""], "non-empty string"),
        ([42], "non-empty string"),
        ([f"skill-{i}" for i in range(21)], "at most 20"),
    ],
)
def test_invalid_skill_ids_are_rejected(skill_ids, message):
    with pytest.raises(ValueError, match=message):
        yaml_to_create_input(make_yaml(skillIds=skill_ids))


def test_update_payload_omits_empty_descriptions():
    payload = yaml_to_update_input(make_yaml())
    assert "logicDescription" not in payload
    assert "attackScenario" not in payload
    create = yaml_to_create_input(make_yaml())
    assert create["logicDescription"] == "" and create["attackScenario"] == ""


def test_update_payload_keeps_descriptions_when_set():
    payload = yaml_to_update_input(make_yaml(logicDescription="what", attackScenario="why"))
    assert payload["logicDescription"] == "what"
    assert payload["attackScenario"] == "why"


WEBHOOK = "3f2b8c1e-5d4a-4e7b-9a6c-1d2e3f4a5b6c"


def test_escalation_and_webhooks_are_not_sent_when_absent():
    for build in (yaml_to_create_input, yaml_to_update_input):
        payload = build(make_yaml())
        assert "isAlwaysEscalatedToIncident" not in payload
        assert "webhookIds" not in payload


def test_escalation_and_webhooks_are_sent_when_set():
    payload = yaml_to_update_input(
        make_yaml(isAlwaysEscalatedToIncident=False, webhookIds=[WEBHOOK.upper()])
    )
    assert payload["isAlwaysEscalatedToIncident"] is False
    assert payload["webhookIds"] == [WEBHOOK]
    assert yaml_to_update_input(make_yaml(webhookIds=[]))["webhookIds"] == []


@pytest.mark.parametrize("mode", ["evidence", "monitor"])
def test_non_alert_modes_always_send_escalation_off(mode):
    payload = yaml_to_update_input(make_yaml(mode=mode))
    assert payload["isAlwaysEscalatedToIncident"] is False


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"isAlwaysEscalatedToIncident": "yes"}, "must be true or false"),
        ({"isAlwaysEscalatedToIncident": True, "mode": "evidence"}, "only allowed in alert mode"),
        ({"webhookIds": ["not-a-uuid"]}, "must be the UUID"),
        ({"webhookIds": [WEBHOOK, WEBHOOK.upper()]}, "is duplicated"),
        ({"webhookIds": [f"{i:08d}-0000-4000-8000-000000000000" for i in range(21)]}, "at most 20"),
    ],
)
def test_invalid_escalation_and_webhooks_are_rejected(overrides, message):
    with pytest.raises(ValueError, match=message):
        yaml_to_create_input(make_yaml(**overrides))


@pytest.mark.parametrize("mode", ["evidence", "monitor"])
def test_skills_outside_alert_mode_are_rejected(mode):
    with pytest.raises(ValueError, match="must be empty in"):
        yaml_to_create_input(make_yaml(mode=mode, skillIds=["s1"]))
    assert yaml_to_create_input(make_yaml(mode=mode, skillIds=[]))["skillIds"] == []


# ---- library files -----------------------------------------------------------

@pytest.mark.parametrize(
    "state,expected",
    [("enabled", "ENABLED"), ("disabled", "DISABLED"), ("test_mode", "TEST_MODE"),
     ("test", "TEST_MODE"), ("TEST-MODE", "TEST_MODE"), ("Enabled", "ENABLED")],
)
def test_library_file_becomes_a_library_state_input(state, expected):
    assert library_state_input(make_library_yaml(state=state)) == {
        "libraryDetectionId": LIBRARY_ID, "name": LIBRARY_NAME, "state": expected, "edits": {},
    }


def test_library_file_without_a_name_is_named_by_its_id():
    doc = make_library_yaml()
    del doc["name"]
    assert library_state_input(doc)["name"] == LIBRARY_ID


@pytest.mark.parametrize("value", [False, "true", "yes", 1, None])
def test_library_must_be_true(value):
    with pytest.raises(ValueError, match="'library' must be true"):
        library_state_input(make_library_yaml(library=value))


@pytest.mark.parametrize(
    "bad_id",
    [LIBRARY_ID.upper(), "root-login", "019e0000-0000-7000-8000-00000000000", f"{LIBRARY_ID}x", 42],
)
def test_library_id_must_be_a_lowercase_uuid(bad_id):
    with pytest.raises(ValueError, match="must be its id in the Vega library"):
        library_state_input(make_library_yaml(id=bad_id))


def test_library_file_without_an_id_fails():
    doc = make_library_yaml()
    del doc["id"]
    with pytest.raises(ValueError, match="missing required field 'id'"):
        library_state_input(doc)


def test_library_id_with_spaces_around_it_is_trimmed():
    assert library_state_input(make_library_yaml(id=f"  {LIBRARY_ID} "))["libraryDetectionId"] == LIBRARY_ID


def test_query_cells_and_skills_are_rejected_on_a_library_file_and_named():
    doc = make_library_yaml(severity="high", query="@x", skillIds=["s"], cells=[])
    with pytest.raises(ValueError) as e:
        library_state_input(doc)
    assert "'cells', 'query', 'skillIds' cannot be set in a Vega library detection file" in str(e.value)
    assert "clone the rule in the Vega UI" in str(e.value)


def test_library_file_fields_are_validated_and_go_out_as_edits():
    doc = make_library_yaml(
        severity="high", mitreTechniques=["T1078"], deduplicationWindowSeconds=600,
        frequencyCron="15m", lookBackSeconds=900, logicDescription="Tuned for us",
    )
    assert library_state_input(doc)["edits"] == {
        "severity": "HIGH", "mitreTechniques": ["T1078"], "deduplicationWindowSeconds": 600,
        "frequencyCron": "15m", "lookBackSeconds": 900, "logicDescription": "Tuned for us",
    }


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"severity": "urgent"}, "severity"),
        ({"mitreTechniques": ["not-a-technique"]}, "mitreTechniques"),
        ({"lookBackSeconds": 0}, "lookBackSeconds"),
        ({"logicDescription": "  "}, "logicDescription"),
        ({"frequencyCron": "1s"}, "frequency"),
    ],
)
def test_bad_library_file_fields_fail_the_check(overrides, message):
    with pytest.raises(ValueError, match=message):
        library_state_input(make_library_yaml(**overrides))


def test_pr_check_warns_that_a_library_field_change_is_an_override(tmp_path):
    f = tmp_path / "lib.yaml"
    f.write_text(yaml.safe_dump(make_library_yaml(severity="high")))
    r = schema_check(f)
    assert r.schema_ok
    assert any("saved as your override" in w and "reset it in the Vega UI" in w for w in r.warnings)


@pytest.mark.parametrize("state", [None, "draft", "on", ""])
def test_library_state_is_required_and_must_be_known(state):
    with pytest.raises(ValueError, match="state"):
        library_state_input(make_library_yaml(state=state))


def test_library_state_key_missing_fails():
    doc = make_library_yaml()
    del doc["state"]
    with pytest.raises(ValueError, match="missing required field 'state'"):
        library_state_input(doc)


@pytest.mark.parametrize("name", ["", "   ", 7, ["a"]])
def test_library_name_must_be_a_non_empty_string(name):
    with pytest.raises(ValueError, match="'name' must be a non-empty string"):
        library_state_input(make_library_yaml(name=name))


def test_validate_detection_file_picks_the_library_rules():
    validate_detection_file(make_library_yaml())
    validate_detection_file(make_yaml())
    with pytest.raises(ValueError, match="missing required field 'severity'"):
        validate_detection_file({"id": "x", "name": "n", "state": "enabled"})


def test_removing_library_true_makes_it_an_incomplete_custom_file():
    doc = make_library_yaml()
    del doc["library"]
    with pytest.raises(ValueError, match="missing required field"):
        validate_detection_file(doc)


def test_library_files_have_no_create_warnings():
    assert create_only_warnings(make_library_yaml()) == []


def test_pr_check_accepts_a_library_file_and_names_a_bad_one(tmp_path):
    good = tmp_path / "good.yaml"
    good.write_text(yaml.safe_dump(make_library_yaml()))
    bad = tmp_path / "bad.yaml"
    bad.write_text(yaml.safe_dump(make_library_yaml(query="@x | take 1")))
    ok = schema_check(good)
    assert ok.schema_ok and ok.warnings == []
    failed = schema_check(bad)
    assert not failed.schema_ok and "'query' cannot be set in a Vega library detection file" in failed.schema_error


TRIGGER_CELL = {"name": "Main", "query": "@CloudTrail | where x", "trigger": True}


def typed_yaml(*cells, **overrides):
    return make_yaml(query=None, cells=[TRIGGER_CELL, *cells], **overrides)


def test_triage_cell_goes_out_typed_and_its_skills_join_the_detection_skills():
    payload = yaml_to_create_input(
        typed_yaml(
            {"name": "Triage", "type": "triage", "instructions": "Check the DC.", "skillIds": ["s2"]},
            skillIds=["s1"],
        )
    )
    assert payload["cells"][1] == {
        "name": "Triage", "query": "", "trigger": False, "type": "TRIAGE",
        "instructions": "Check the DC.", "skillIds": ["s2"],
    }
    assert payload["cells"][0] == {"name": "Main", "query": "@CloudTrail | where x", "trigger": True}
    assert payload["skillIds"] == ["s1", "s2"]


@pytest.mark.parametrize(
    "cells, overrides, message",
    [
        ([{"name": "T", "type": "triage", "query": "@X"}], {}, "cannot have a query"),
        ([{"name": "T", "type": "triage", "trigger": True}], {}, "trigger must be a query cell"),
        ([{"name": "T", "type": "triage"}, {"name": "U", "type": "triage"}], {}, "at most one triage cell"),
        ([{"name": "T", "type": "triage"}], {"mode": "evidence"}, "only allowed in alert mode"),
        ([{"name": "I", "type": "investigation", "instructions": "x"}], {"mode": "monitor"}, "not allowed in monitor mode"),
        ([{"name": "I", "type": "investigation"}], {}, "needs skillIds, instructions or both"),
        ([{"name": "T", "type": "triage", "skillIds": ["a", "a"]}], {}, "duplicated"),
        ([{"name": "T", "type": "triage", "skillIds": [f"s{i}" for i in range(21)]}], {}, "at most 20"),
        ([{"name": "I", "type": "investigation", "skillIds": [f"s{i}" for i in range(11)]}], {}, "at most 10"),
        ([{"name": "I", "type": "investigation", "instructions": "x" * 4001}], {}, "at most 4000"),
        ([{"name": "T", "type": "triage", "instructions": "x" * (16 * 1024 + 1)}], {}, "16 KB"),
        ([{"name": "T", "type": "playbook"}], {}, "query, triage or investigation"),
        ([{"name": "Q", "query": "@X", "skillIds": ["s1"]}], {}, "belong on a triage or investigation cell"),
    ],
)
def test_typed_cell_rules(cells, overrides, message):
    with pytest.raises(ValueError, match=message):
        yaml_to_create_input(typed_yaml(*cells, **overrides))


def test_investigation_cell_in_evidence_mode_keeps_its_skills_off_the_detection():
    payload = yaml_to_create_input(
        typed_yaml({"name": "Inv", "type": "investigation", "skillIds": ["i1"]}, mode="evidence")
    )
    assert payload["cells"][1]["type"] == "INVESTIGATION"
    assert payload["skillIds"] == []


def test_investigation_cell_skills_in_alert_mode_stay_on_the_cell():
    payload = yaml_to_create_input(
        typed_yaml({"name": "Inv", "type": "investigation", "skillIds": ["i1"]}, skillIds=["s1"])
    )
    assert payload["cells"][1]["skillIds"] == ["i1"]
    assert payload["skillIds"] == ["s1"]


def test_library_file_lookback_shorter_than_its_schedule_fails():
    from scripts.translator import library_state_input
    with pytest.raises(ValueError, match="must be >= the 1800s"):
        library_state_input({"id": "ee3a5b55-c702-4f63-9e46-37e01aae301f", "library": True, "state": "test_mode",
                             "frequencyCron": "30m", "lookBackSeconds": 300})


def test_triage_cell_skills_plus_detection_skills_over_the_cap_fail():
    with pytest.raises(ValueError, match="together name 21 skills"):
        yaml_to_create_input(
            typed_yaml(
                {"name": "T", "type": "triage", "skillIds": [f"t{i}" for i in range(11)]},
                skillIds=[f"s{i}" for i in range(10)],
            )
        )


def test_library_file_keeps_vegas_own_references():
    from scripts.translator import library_state_input
    refs = ["sigma_rule_id: abc", "https://example.com/a"]
    detection = {"id": "ee3a5b55-c702-4f63-9e46-37e01aae301f", "library": True, "state": "test_mode", "references": refs}
    assert library_state_input(detection)["edits"]["references"] == refs


def test_library_false_is_a_regular_detection_file():
    from scripts.translator import is_library_file, validate_detection_file
    doc = make_yaml(library=False)
    assert not is_library_file(doc)
    validate_detection_file(doc)
