import importlib.util
import json
import os
import sys
from pathlib import Path

from cfnlint.decode import decode

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "infra" / "template.yaml"
LAMBDAS = ("scan", "findings")

# Same layout as Lambda: the layer in /opt/python, each function's own modules
# (checks.py, agent_view.py, ...) next to its handler. Module names must be unique
# across Lambdas; every handler.py is loaded by path with load_handler().
sys.path.insert(0, str(ROOT / "lambdas" / "shared"))
for _name in LAMBDAS:
    sys.path.insert(0, str(ROOT / "lambdas" / _name))

# Fake credentials so boto3 never touches a real account.
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ.pop("AWS_PROFILE", None)


def load_handler(lambda_name: str):
    """Load lambdas/<name>/handler.py as module '<name>_handler' (every Lambda has a handler.py)."""
    module_name = f"{lambda_name}_handler"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, ROOT / "lambdas" / lambda_name / "handler.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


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


def assert_role_follows_security_rules(role_logical_id: str):
    """security.md: no managed policies, no wildcards, no shell, Resource "*" only for Describe/List."""
    role, doc = template_role(role_logical_id)
    assert "ManagedPolicyArns" not in role
    assert len(role["Policies"]) == 1
    forbidden_prefixes = ("iam:", "ssm:", "ec2-instance-connect:", "lambda:")
    for stmt in doc["Statement"]:
        assert stmt["Effect"] == "Allow"
        for action in stmt["Action"]:
            assert "*" not in action
            assert not action.startswith(forbidden_prefixes)
        if stmt["Resource"] == "*":
            assert all(a.split(":")[1].startswith(("Describe", "List")) for a in stmt["Action"])
    return doc
