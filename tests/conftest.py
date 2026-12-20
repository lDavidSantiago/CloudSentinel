import importlib.util
import json
import os
import sys
from pathlib import Path

from cfnlint.decode import decode

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "infra" / "template.yaml"

# The layer, as in Lambda's /opt/python. Lambda code is NOT put on sys.path: several
# Lambdas have a handler.py, so each one is loaded by file path with load_lambda_module().
sys.path.insert(0, str(ROOT / "lambdas" / "shared"))

# Fake credentials so boto3 never touches a real account.
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ.pop("AWS_PROFILE", None)


def load_lambda_module(lambda_name: str, module: str, register_as: str | None = None):
    """Load lambdas/<lambda_name>/<module>.py by path.

    Helper modules (checks, agent_view) are registered under their own name because the
    handler imports them as `from checks import ...`; keep those names unique across Lambdas.
    """
    name = register_as or module
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "lambdas" / lambda_name / f"{module}.py")
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[name] = loaded
    spec.loader.exec_module(loaded)
    return loaded


def load_handler(lambda_name: str):
    """lambdas/<name>/handler.py as module '<name>_handler'. Load its helper modules first."""
    return load_lambda_module(lambda_name, "handler", register_as=f"{lambda_name}_handler")


# ---------- IAM: iam/<lambda>-policy.json must match the role in infra/template.yaml ----------

def sub_string(value):
    """{"Fn::Sub": "..."} -> "...". Lists are handled item by item."""
    if isinstance(value, list):
        return [sub_string(v) for v in value]
    if isinstance(value, dict) and "Fn::Sub" in value:
        sub = value["Fn::Sub"]
        return sub[0] if isinstance(sub, list) else sub
    return value


def template_role(role_logical_id: str):
    """(role properties, policy document) of a role in infra/template.yaml."""
    template, matches = decode(str(TEMPLATE))
    assert not matches, matches
    role = template["Resources"][role_logical_id]["Properties"]
    return role, role["Policies"][0]["PolicyDocument"]


def assert_policy_file_matches(role_logical_id: str, policy_file: str):
    _, doc = template_role(role_logical_id)
    in_template = json.loads(json.dumps(doc, default=str))
    for stmt, original in zip(in_template["Statement"], doc["Statement"]):
        stmt["Resource"] = sub_string(original["Resource"])
    in_file = json.loads((ROOT / "iam" / policy_file).read_text(encoding="utf-8"))
    assert in_template == in_file


# Get* actions that AWS does not allow restricting to a resource (only Resource "*" works).
# Listed in security.md; any other Get* must name its resource.
UNRESTRICTABLE_GET_ACTIONS = {
    "iam:GetAccountSummary",
    "cloudwatch:GetMetricData",
    "s3:GetAccountPublicAccessBlock",
}


def _is_read_only(action: str) -> bool:
    return action.split(":")[1].startswith(("Describe", "List", "Get"))


def assert_role_follows_security_rules(role_logical_id: str):
    """security.md: no managed policies, no wildcards, no shell, IAM read-only,
    Resource "*" only for Describe/List and the listed unrestrictable Get actions."""
    role, doc = template_role(role_logical_id)
    assert "ManagedPolicyArns" not in role
    assert len(role["Policies"]) == 1
    forbidden_prefixes = ("ssm:", "ec2-instance-connect:", "lambda:")
    for stmt in doc["Statement"]:
        assert stmt["Effect"] == "Allow"
        for action in stmt["Action"]:
            assert "*" not in action
            assert not action.startswith(forbidden_prefixes)
            if action.startswith("iam:"):
                assert _is_read_only(action), action
        if stmt["Resource"] == "*":
            for action in stmt["Action"]:
                assert (
                    action.split(":")[1].startswith(("Describe", "List")) or action in UNRESTRICTABLE_GET_ACTIONS
                ), action
    return doc
