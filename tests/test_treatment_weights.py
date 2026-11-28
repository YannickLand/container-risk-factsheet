"""Tests for technique-specific treatment weights in factsheets."""

from pathlib import Path

import pytest

from factsheet.factsheet_generator import _annotate_treatments, generate_factsheet_from_file
from factsheet.risk_model import build_assumption_weight_index


def _rule_graph() -> dict:
    return {
        "@graph": [
            {
                "@id": "csro:RuleA",
                "@type": "csro:ExploitabilityCalculationRule",
                "csro:appliesTo": {"@id": "csro:TechniqueA"},
                "csro:hasWeight": {"@id": "csro:WeightA"},
            },
            {
                "@id": "csro:WeightA",
                "csro:refersToAssumption": {"@id": "csro:Assumption"},
                "csro:weightValue": {"@value": "3.0", "@type": "xsd:decimal"},
                "csro:effectDescription": "Effect A",
            },
            {
                "@id": "csro:RuleB",
                "@type": "csro:ExposureCalculationRule",
                "csro:appliesTo": {"@id": "csro:TechniqueB"},
                "csro:hasWeight": [{"@id": "csro:WeightB"}],
            },
            {
                "@id": "csro:WeightB",
                "csro:refersToAssumption": {"@id": "csro:Assumption"},
                "csro:weightValue": 0,
            },
        ]
    }


def _action(technique: str) -> dict:
    return {
        "csro:appliesTechnique": {"@id": technique},
        "csro:causesImpact": {
            "csro:indicates": {
                "csro:isTreatedBy": [{
                    "@id": "csro:Treatment",
                    "csro:addresses": {"@id": "csro:Assumption"},
                }]
            }
        },
    }


def test_same_treatment_has_action_specific_weights_and_state():
    actions = [_action("csro:TechniqueA"), _action("csro:TechniqueB")]
    states = [{"AssumptionID": "csro:Assumption", "CalculatedSatisfactionState": "Unknown"}]
    _annotate_treatments(actions, states, build_assumption_weight_index(_rule_graph()))

    contexts = [
        action["csro:causesImpact"]["csro:indicates"]["csro:isTreatedBy"][0]["TreatmentContext"]
        for action in actions
    ]
    assert contexts[0] == {
        "AssumptionSatisfactionState": "Unknown",
        "Exploitability": {
            "RuleID": "csro:RuleA",
            "AssumptionWeightID": "csro:WeightA",
            "WeightValue": 3.0,
            "EffectDescription": "Effect A",
        },
        "Exposure": None,
    }
    assert contexts[1]["Exploitability"] is None
    assert contexts[1]["Exposure"]["WeightValue"] == 0
    assert contexts[1]["Exposure"]["EffectDescription"] is None


def test_missing_or_invalid_rule_weights_fail_explicitly():
    graph = _rule_graph()
    graph["@graph"][1]["csro:weightValue"] = "invalid"
    with pytest.raises(RuntimeError, match="Invalid weight value"):
        build_assumption_weight_index(graph)

    graph = _rule_graph()
    graph["@graph"].pop(1)
    with pytest.raises(RuntimeError, match="Missing assumption weight"):
        build_assumption_weight_index(graph)


def test_duplicate_technique_assumption_dimension_fails_explicitly():
    graph = _rule_graph()
    duplicate = dict(graph["@graph"][0], **{"@id": "csro:DuplicateRule"})
    graph["@graph"].append(duplicate)
    with pytest.raises(RuntimeError, match="Duplicate Exploitability"):
        build_assumption_weight_index(graph)


def test_generated_factsheet_uses_refreshed_image_weight():
    example = Path(__file__).resolve().parents[1] / "example" / "docker-compose.yml"
    factsheet = generate_factsheet_from_file(str(example))
    actions = factsheet["analyzer"]["PossibleAttackActions"]
    action = next(
        action for action in actions
        if action["csro:appliesTechnique"]["@id"] == "csro:ContainerExploitPublicFacingApp"
    )
    treatments = action["csro:causesImpact"]["csro:indicates"]["csro:isTreatedBy"]
    treatment = next(t for t in treatments if t["csro:addresses"]["@id"] == "csro:IMG_1")
    context = treatment["TreatmentContext"]
    assert context["AssumptionSatisfactionState"] == "Unknown"
    assert context["Exploitability"]["WeightValue"] == 1.0
    assert context["Exploitability"]["AssumptionWeightID"].endswith("_IMG-1_Weight")
    assert context["Exposure"]["WeightValue"] == 1.0

    updated = generate_factsheet_from_file(str(example), overrides={"IMG-1": "Satisfied"})
    updated_action = next(
        action for action in updated["analyzer"]["PossibleAttackActions"]
        if action["csro:appliesTechnique"]["@id"] == "csro:ContainerExploitPublicFacingApp"
    )
    remaining = updated_action["csro:causesImpact"]["csro:indicates"]["csro:isTreatedBy"]
    assert all(t["csro:addresses"]["@id"] != "csro:IMG_1" for t in remaining)

