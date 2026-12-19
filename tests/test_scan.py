import importlib.util
import json
import sys

import boto3
import pytest
from cfnlint.decode import decode
from moto import mock_aws

from conftest import ROOT

SCAN_DIR = ROOT / "lambdas" / "scan"


def _load(module_name, path):
    """Load a Lambda module by path under a unique name (other Lambdas also have handler.py)."""
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


# handler.py does "from checks import ...", so checks is registered first under that name.
checks = _load("checks", SCAN_DIR / "checks.py")
handler = _load("scan_handler", SCAN_DIR / "handler.py")

TABLE = "Findings"
SECRET = "test-secret-value-1234"


# ---------- helpers ----------

def url_event(secret=None, method="POST"):
    headers = {"content-type": "application/json"}
    if secret is not None:
        headers["x-guardian-secret"] = secret
    return {
        "version": "2.0",
        "headers": headers,
        "requestContext": {"http": {"method": method}},
        "body": "",
    }


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("TABLE_FINDINGS", TABLE)
    monkeypatch.setenv("GUARDIAN_SECRET", SECRET)
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        table = ddb.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "finding_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "finding_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ec2 = boto3.client("ec2", region_name="us-east-1")
        yield {"ec2": ec2, "table": table}


def make_sg(ec2, name, permissions, tags=None):
    kwargs = {"GroupName": name, "Description": name}
    if tags:
        kwargs["TagSpecifications"] = [{"ResourceType": "security-group", "Tags": tags}]
    group_id = ec2.create_security_group(**kwargs)["GroupId"]
    if permissions:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=permissions)
    return group_id


SSH_WORLD = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]


# ---------- acceptance criteria (issue #1) ----------

def test_open_ssh_creates_finding(aws):
    group_id = make_sg(aws["ec2"], "prod-web-sg", SSH_WORLD)

    resp = handler.handler(url_event(SECRET), None)

    assert resp["statusCode"] == 200
    assert resp["headers"]["Content-Type"] == "application/json"
    assert "Access-Control-Allow-Origin" in resp["headers"]
    item = aws["table"].get_item(Key={"finding_id": f"sg_open_ssh#{group_id}"})["Item"]
    assert item["type"] == "sg_open_ssh"
    assert item["source"] == "scan"
    assert item["severity"] == "high"
    assert item["action"] == "fix"
    assert item["status"] == "open"
    assert item["resource"] == group_id
    assert item["resource_name"] == "prod-web-sg"
    assert item["evidence"]["port"] == 22
    assert item["evidence"]["cidr"] == "0.0.0.0/0"
    assert item["created_at"].endswith("Z")
    assert item["fixed_at"] is None and item["approved_by"] is None


def test_honeypot_group_is_skipped(aws):
    make_sg(aws["ec2"], "honeypot-sg", SSH_WORLD, tags=[{"Key": "guardian:role", "Value": "honeypot"}])

    resp = handler.handler(url_event(SECRET), None)

    assert resp["statusCode"] == 200
    assert aws["table"].scan()["Items"] == []


@pytest.mark.parametrize("secret", [None, "", "wrong-secret"])
def test_bad_or_missing_secret_returns_401_without_scanning(aws, secret):
    make_sg(aws["ec2"], "prod-web-sg", SSH_WORLD)

    resp = handler.handler(url_event(secret), None)

    assert resp["statusCode"] == 401
    assert json.loads(resp["body"]) == {"error": "unauthorized"}
    assert aws["table"].scan()["Items"] == []


# ---------- extra behaviour ----------

def test_401_when_server_secret_not_configured(aws, monkeypatch):
    monkeypatch.setenv("GUARDIAN_SECRET", "")
    assert handler.handler(url_event(""), None)["statusCode"] == 401


def test_header_name_is_case_insensitive(aws):
    event = url_event()
    event["headers"]["X-Guardian-Secret"] = SECRET
    assert handler.handler(event, None)["statusCode"] == 200


def test_non_post_returns_405(aws):
    assert handler.handler(url_event(SECRET, method="GET"), None)["statusCode"] == 405


def test_direct_invoke_by_agent_needs_no_header_and_returns_small_dict(aws):
    group_id = make_sg(aws["ec2"], "prod-web-sg", SSH_WORLD)

    result = handler.handler({}, None)

    assert "statusCode" not in result
    assert result["count"] == 1
    assert result["results"] == {"created": 1}
    assert result["findings"][0]["finding_id"] == f"sg_open_ssh#{group_id}"


def test_direct_invoke_truncates_to_10_items(aws):
    for i in range(12):
        make_sg(aws["ec2"], f"sg-{i}", SSH_WORLD)

    result = handler.handler({}, None)

    assert result["count"] == 12
    assert len(result["findings"]) == 10
    assert result["truncated"] is True


def test_direct_invoke_error_is_returned_as_data(aws, monkeypatch):
    monkeypatch.delenv("TABLE_FINDINGS")
    result = handler.handler({}, None)
    assert set(result) == {"error"}


def test_http_error_does_not_leak_details(aws, monkeypatch):
    monkeypatch.delenv("TABLE_FINDINGS")
    resp = handler.handler(url_event(SECRET), None)
    assert resp["statusCode"] == 500
    assert json.loads(resp["body"]) == {"error": "scan failed"}


def test_ipv6_world_is_detected(aws):
    group_id = make_sg(
        aws["ec2"],
        "ipv6-sg",
        [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
    )
    handler.handler({}, None)
    item = aws["table"].get_item(Key={"finding_id": f"sg_open_ssh#{group_id}"})["Item"]
    assert item["evidence"]["cidr"] == "::/0"


def test_rescan_is_idempotent_and_keeps_created_at(aws):
    group_id = make_sg(aws["ec2"], "prod-web-sg", SSH_WORLD)
    handler.handler({}, None)
    key = {"finding_id": f"sg_open_ssh#{group_id}"}
    aws["table"].update_item(
        Key=key,
        UpdateExpression="SET created_at = :c, explanation = :e",
        ExpressionAttributeValues={":c": "2026-01-01T00:00:00Z", ":e": {"summary": "cached"}},
    )

    result = handler.handler({}, None)

    assert result["results"] == {"updated": 1}
    assert len(aws["table"].scan()["Items"]) == 1
    item = aws["table"].get_item(Key=key)["Item"]
    assert item["created_at"] == "2026-01-01T00:00:00Z"
    assert item["explanation"] == {"summary": "cached"}


def test_fixed_finding_is_reopened_when_rule_is_still_there(aws):
    group_id = make_sg(aws["ec2"], "prod-web-sg", SSH_WORLD)
    key = {"finding_id": f"sg_open_ssh#{group_id}"}
    aws["table"].put_item(
        Item={**key, "status": "fixed", "fixed_at": "2026-01-02T00:00:00Z", "approved_by": "ana",
              "created_at": "2026-01-01T00:00:00Z"}
    )

    result = handler.handler({}, None)

    assert result["results"] == {"reopened": 1}
    item = aws["table"].get_item(Key=key)["Item"]
    assert item["status"] == "open"
    assert item["fixed_at"] is None and item["approved_by"] is None
    assert item["created_at"] == "2026-01-01T00:00:00Z"


@pytest.mark.parametrize("status", ["pending", "blocked"])
def test_pending_and_blocked_keep_their_status(aws, status):
    group_id = make_sg(aws["ec2"], "prod-web-sg", SSH_WORLD)
    key = {"finding_id": f"sg_open_ssh#{group_id}"}
    aws["table"].put_item(Item={**key, "status": status, "created_at": "2026-01-01T00:00:00Z"})

    result = handler.handler({}, None)

    assert result["results"] == {f"kept_{status}": 1}
    item = aws["table"].get_item(Key=key)["Item"]
    assert item["status"] == status
    assert item["evidence"]["port"] == 22
    assert item["updated_at"].endswith("Z")


# ---------- pure rule logic (no AWS) ----------

@pytest.mark.parametrize(
    "perm, expected",
    [
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, True),
        ({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, True),
        ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, True),
        ({"IpProtocol": "6", "FromPort": 20, "ToPort": 30, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}, True),
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}, False),
        ({"IpProtocol": "tcp", "FromPort": 2222, "ToPort": 2222, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, False),
        ({"IpProtocol": "udp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, False),
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "PrefixListIds": [{"PrefixListId": "pl-1"}]}, False),
    ],
)
def test_open_to_internet_rules(perm, expected):
    assert bool(checks.open_to_internet([perm], 22)) is expected


def test_is_honeypot_needs_exact_tag():
    assert checks.is_honeypot([{"Key": "guardian:role", "Value": "honeypot"}])
    assert not checks.is_honeypot([{"Key": "guardian:role", "Value": "prod"}])
    assert not checks.is_honeypot(None)


# ---------- IAM: iam/scan-policy.json must match infra/scan.yaml ----------

def _template_policy():
    template, matches = decode(str(ROOT / "infra" / "scan.yaml"))
    assert not matches, matches
    role = template["Resources"]["ScanRole"]["Properties"]
    return role, role["Policies"][0]["PolicyDocument"]


def _sub_string(value):
    """Turn {"Fn::Sub": "..."} or {"Fn::Sub": ["...", {...}]} into its template string."""
    if isinstance(value, dict) and "Fn::Sub" in value:
        sub = value["Fn::Sub"]
        return sub[0] if isinstance(sub, list) else sub
    return value


def test_iam_policy_file_matches_template():
    _, doc = _template_policy()
    in_template = json.loads(json.dumps(doc, default=str))
    for stmt, original in zip(in_template["Statement"], doc["Statement"]):
        stmt["Resource"] = _sub_string(original["Resource"])
    in_file = json.loads((ROOT / "iam" / "scan-policy.json").read_text(encoding="utf-8"))
    assert in_template == in_file


def test_scan_role_follows_security_rules():
    role, doc = _template_policy()
    assert "ManagedPolicyArns" not in role  # no SecurityAudit / AWSLambdaBasicExecutionRole
    assert len(role["Policies"]) == 1
    forbidden_prefixes = ("iam:", "ssm:", "ec2-instance-connect:", "lambda:")
    for stmt in doc["Statement"]:
        assert stmt["Effect"] == "Allow"
        for action in stmt["Action"]:
            assert "*" not in action
            assert not action.startswith(forbidden_prefixes)
        if stmt["Resource"] == "*":
            assert all(a.split(":")[1].startswith(("Describe", "List")) for a in stmt["Action"])
    writes = [a for s in doc["Statement"] for a in s["Action"] if a.startswith("dynamodb:")]
    assert writes == ["dynamodb:UpdateItem"]
