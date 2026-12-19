"""The SSM document in infra/agent.yaml must match ssm/Guardian-ReadOnlyChecks.yaml."""

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]


class CfnLoader(yaml.SafeLoader):
    """SafeLoader that accepts CloudFormation tags (!Ref, !Sub, ...) as plain values."""


CfnLoader.add_multi_constructor("!", lambda loader, suffix, node: None)


def test_template_document_matches_repo_file():
    template = yaml.load((REPO / "infra" / "agent.yaml").read_text(encoding="utf-8"), Loader=CfnLoader)
    in_template = template["Resources"]["ReadOnlyChecksDocument"]["Properties"]["Content"]
    in_repo = yaml.safe_load((REPO / "ssm" / "Guardian-ReadOnlyChecks.yaml").read_text(encoding="utf-8"))
    assert in_template == in_repo


def test_document_only_offers_the_fixed_menu():
    doc = yaml.safe_load((REPO / "ssm" / "Guardian-ReadOnlyChecks.yaml").read_text(encoding="utf-8"))
    check = doc["parameters"]["check"]
    assert check["allowedValues"], "the check parameter must be a fixed menu"
    assert "default" not in check
