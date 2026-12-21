import base64
import json

import boto3
import pytest
from moto import mock_aws

from conftest import (
    assert_policy_file_matches,
    assert_role_follows_security_rules,
    load_handler,
    load_lambda_module,
    sub_string,
    template_role,
)

# handler.py does "from sg_fix import ...", so sg_fix is registered first under that name.
sg_fix = load_lambda_module("fix", "sg_fix")
handler = load_handler("fix")

TABLE = "Findings"
SECRET = "test-secret-value-1234"
HONEYPOT_TAGS = [{"Key": "guardian:role", "Value": "honeypot"}]


# ---------- helpers ----------

def url_event(body=None, secret=SECRET, method="POST", raw=None, b64=False):
    headers = {"content-type": "application/json"}
    if secret is not None:
        headers["x-guardian-secret"] = secret
    text = raw if raw is not None else json.dumps(body if body is not None else {})
    if b64:
        text = base64.b64encode(text.encode()).decode()
    return {
        "version": "2.0",
        "headers": headers,
        "requestContext": {"http": {"method": method}},
        "body": text,
        "isBase64Encoded": b64,
    }


def call(body, **kwargs):
    resp = handler.handler(url_event(body, **kwargs), None)
    return resp["statusCode"], json.loads(resp["body"])


def create_findings_table(ddb):
    return ddb.create_table(
        TableName=TABLE,
        KeySchema=[{"AttributeName": "finding_id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "finding_id", "AttributeType": "S"},
            {"AttributeName": "status", "AttributeType": "S"},
            {"AttributeName": "created_at", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[{
            "IndexName": "status-index",
            "KeySchema": [
                {"AttributeName": "status", "KeyType": "HASH"},
                {"AttributeName": "created_at", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "ALL"},
        }],
        BillingMode="PAY_PER_REQUEST",
    )


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("TABLE_FINDINGS", TABLE)
    monkeypatch.setenv("TABLE_PENDING_ACTIONS", "PendingActions")
    monkeypatch.setenv("GUARDIAN_SECRET", SECRET)
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        actions = ddb.create_table(
            TableName="PendingActions",
            KeySchema=[{"AttributeName": "action_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "action_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield {"ec2": boto3.client("ec2", region_name="us-east-1"), "table": create_findings_table(ddb),
               "actions": actions}


def make_sg(ec2, name, permissions, tags=None):
    kwargs = {"GroupName": name, "Description": name}
    if tags:
        kwargs["TagSpecifications"] = [{"ResourceType": "security-group", "Tags": tags}]
    group_id = ec2.create_security_group(**kwargs)["GroupId"]
    if permissions:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=permissions)
    return group_id


def add_finding(table, group_id, status="open"):
    finding_id = f"sg_open_ssh#{group_id}"
    table.put_item(Item={
        "finding_id": finding_id, "type": "sg_open_ssh", "source": "scan", "resource": group_id,
        "severity": "high", "action": "fix", "status": status, "created_at": "2026-12-19T10:00:00Z",
        "fixed_at": None, "approved_by": None,
    })
    return finding_id


def inbound(ec2, group_id):
    """Inbound rules as (protocol, from, to, cidr, description) tuples."""
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [group_id]}])
    return sorted(
        (r["IpProtocol"], r.get("FromPort"), r.get("ToPort"), r.get("CidrIpv4") or r.get("CidrIpv6"),
         r.get("Description"))
        for r in rules["SecurityGroupRules"] if not r["IsEgress"]
    )


SSH_WORLD = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "ssh from anywhere"}]}
SSH_WORLD_V6 = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
SSH_OFFICE = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.10/32"}]}
HTTPS_WORLD = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
ALL_WORLD = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
RANGE_WORLD = {"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}


# ---------- apply ----------

def test_apply_revokes_only_ssh_rules_and_records_audit(aws):
    ec2, table = aws["ec2"], aws["table"]
    group = make_sg(ec2, "prod-web-sg", [SSH_WORLD, SSH_WORLD_V6, SSH_OFFICE, HTTPS_WORLD])
    finding_id = add_finding(table, group)

    status, body = call({"finding_id": finding_id})

    assert status == 200
    assert body["result"] == "fixed"
    assert {r["cidr"] for r in body["revoked_rules"]} == {"0.0.0.0/0", "::/0"}
    assert inbound(ec2, group) == [
        ("tcp", 22, 22, "203.0.113.10/32", None),
        ("tcp", 443, 443, "0.0.0.0/0", None),
    ]
    item = table.get_item(Key={"finding_id": finding_id})["Item"]
    assert item["status"] == "fixed"
    assert item["approved_by"] == "dashboard"
    assert item["fixed_at"].endswith("Z")
    assert len(item["remediation"]["revoked_rules"]) == 2
    assert item["audit"][0]["operation"] == "apply"
    assert item["audit"][0]["security_group"] == group
    assert sorted(item["audit"][0]["rules"]) == sorted(r["rule_id"] for r in body["revoked_rules"])


def test_apply_accepts_pending_finding(aws):
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group, status="pending")
    assert call({"finding_id": finding_id, "operation": "apply"})[0] == 200


@pytest.mark.parametrize("status", ["fixed", "blocked"])
def test_apply_on_closed_finding_is_409_and_changes_nothing(aws, status):
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group, status=status)

    code, body = call({"finding_id": finding_id})

    assert code == 409 and body == {"error": f"finding is {status}"}
    assert len(inbound(aws["ec2"], group)) == 1


def test_apply_when_already_closed_marks_fixed_with_nothing_revoked(aws):
    group = make_sg(aws["ec2"], "sg", [HTTPS_WORLD])
    finding_id = add_finding(aws["table"], group)

    code, body = call({"finding_id": finding_id})

    assert code == 200 and body["revoked_rules"] == []
    item = aws["table"].get_item(Key={"finding_id": finding_id})["Item"]
    assert item["status"] == "fixed" and item["remediation"]["revoked_rules"] == []


@pytest.mark.parametrize("broad", [ALL_WORLD, RANGE_WORLD])
def test_broad_rule_needs_manual_fix_and_nothing_changes(aws, broad):
    ec2, table = aws["ec2"], aws["table"]
    group = make_sg(ec2, "legacy-sg", [broad, SSH_WORLD])
    finding_id = add_finding(table, group)
    before = inbound(ec2, group)

    code, body = call({"finding_id": finding_id})

    assert code == 409
    assert body["result"] == "manual" and body["finding_id"] == finding_id
    assert any(group in step and "legacy-sg" in step for step in body["manual_steps"])
    assert inbound(ec2, group) == before  # all or nothing: the exact 22 rule stays too
    assert table.get_item(Key={"finding_id": finding_id})["Item"]["status"] == "open"


def test_honeypot_group_is_protected(aws):
    group = make_sg(aws["ec2"], "honeypot-sg", [SSH_WORLD], tags=HONEYPOT_TAGS)
    finding_id = add_finding(aws["table"], group)

    code, body = call({"finding_id": finding_id})

    assert code == 403 and body == {"error": "protected resource"}
    assert len(inbound(aws["ec2"], group)) == 1


def test_deleted_group_is_404(aws):
    group = make_sg(aws["ec2"], "gone", [])
    finding_id = add_finding(aws["table"], group)
    aws["ec2"].delete_security_group(GroupId=group)
    assert call({"finding_id": finding_id}) == (404, {"error": "security group not found"})


def test_unknown_finding_is_404(aws):
    assert call({"finding_id": "sg_open_ssh#sg-0123456789abcdef0"}) == (404, {"error": "finding not found"})


def test_finding_with_bad_resource_is_rejected(aws):
    finding_id = "sg_open_ssh#sg-0123456789abcdef0"
    aws["table"].put_item(Item={"finding_id": finding_id, "status": "open", "resource": "sg-x; rm -rf",
                                "created_at": "2026-12-19T10:00:00Z"})
    assert call({"finding_id": finding_id}) == (409, {"error": "finding has an invalid resource"})


def test_base64_body_is_accepted(aws):
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group)
    assert call({"finding_id": finding_id}, b64=True)[0] == 200


def test_second_click_while_fixing_is_409_and_first_wins(aws, monkeypatch):
    ec2, table = aws["ec2"], aws["table"]
    group = make_sg(ec2, "sg", [SSH_WORLD])
    finding_id = add_finding(table, group)
    original = handler._live_rules
    second = {}

    def live_rules_while_another_click_arrives(ec2_client, sg_id):
        if not second:
            second["response"] = call({"finding_id": finding_id})
        return original(ec2_client, sg_id)

    monkeypatch.setattr(handler, "_live_rules", live_rules_while_another_click_arrives)
    status, body = call({"finding_id": finding_id})
    assert second["response"] == (409, {"error": "finding changed, reload"})
    assert status == 200 and len(body["revoked_rules"]) == 1
    item = table.get_item(Key={"finding_id": finding_id})["Item"]
    assert item["status"] == "fixed" and len(item["audit"]) == 1
    assert "fix_lock" not in item


def test_scanner_resolving_meanwhile_still_saves_remediation(aws, monkeypatch):
    # Before the lock, the revoke happened but the conditional write failed and undo was lost.
    table = aws["table"]
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(table, group)
    original = handler._live_rules

    def live_rules_then_scanner_resolves(ec2, sg_id):
        rules = original(ec2, sg_id)
        table.update_item(Key={"finding_id": finding_id}, UpdateExpression="SET #s = :f",
                          ExpressionAttributeNames={"#s": "status"},
                          ExpressionAttributeValues={":f": "fixed"})
        return rules

    monkeypatch.setattr(handler, "_live_rules", live_rules_then_scanner_resolves)
    assert call({"finding_id": finding_id})[0] == 200
    item = table.get_item(Key={"finding_id": finding_id})["Item"]
    assert len(item["remediation"]["revoked_rules"]) == 1
    assert call({"finding_id": finding_id, "operation": "undo"})[0] == 200


def test_lock_is_released_when_nothing_changes(aws):
    table = aws["table"]
    group = make_sg(aws["ec2"], "sg", [ALL_WORLD])
    finding_id = add_finding(table, group)
    assert call({"finding_id": finding_id})[1]["result"] == "manual"
    assert call({"finding_id": finding_id})[1]["result"] == "manual"  # not 409: lock was dropped
    assert "fix_lock" not in table.get_item(Key={"finding_id": finding_id})["Item"]


@pytest.mark.parametrize("lock_at, expected", [("2000-01-01T00:00:00Z", 200), ("2999-01-01T00:00:00Z", 409)])
def test_only_a_stale_lock_can_be_taken(aws, lock_at, expected):
    table = aws["table"]
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(table, group)
    table.update_item(Key={"finding_id": finding_id}, UpdateExpression="SET fix_lock = :t, fix_lock_at = :a",
                      ExpressionAttributeValues={":t": "crashed-run", ":a": lock_at})
    assert call({"finding_id": finding_id})[0] == expected


# ---------- undo ----------

def test_undo_restores_the_revoked_rules(aws):
    ec2, table = aws["ec2"], aws["table"]
    group = make_sg(ec2, "prod-web-sg", [SSH_WORLD, SSH_WORLD_V6, HTTPS_WORLD])
    finding_id = add_finding(table, group)
    before = inbound(ec2, group)
    call({"finding_id": finding_id})

    code, body = call({"finding_id": finding_id, "operation": "undo"})

    assert code == 200 and body["result"] == "reopened"
    assert len(body["restored_rules"]) == 2
    assert inbound(ec2, group) == before  # same CIDRs and description
    item = table.get_item(Key={"finding_id": finding_id})["Item"]
    assert item["status"] == "open"
    assert item["fixed_at"] is None and item["approved_by"] is None
    assert "remediation" not in item
    assert [a["operation"] for a in item["audit"]] == ["apply", "undo"]


def test_undo_when_rule_already_back_is_ok(aws):
    ec2 = aws["ec2"]
    group = make_sg(ec2, "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group)
    call({"finding_id": finding_id})
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[SSH_WORLD])

    assert call({"finding_id": finding_id, "operation": "undo"})[0] == 200
    assert len(inbound(ec2, group)) == 1


def test_undo_on_open_finding_is_409(aws):
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group)
    assert call({"finding_id": finding_id, "operation": "undo"}) == (409, {"error": "finding is open"})


def test_undo_without_remediation_is_409(aws):
    """Fixed by the scanner (resolved outside Guardian): there is nothing to restore."""
    group = make_sg(aws["ec2"], "sg", [])
    finding_id = add_finding(aws["table"], group, status="fixed")
    assert call({"finding_id": finding_id, "operation": "undo"}) == (409, {"error": "nothing to undo"})


def test_undo_never_opens_a_tampered_rule(aws):
    ec2, table = aws["ec2"], aws["table"]
    group = make_sg(ec2, "sg", [])
    finding_id = add_finding(table, group, status="fixed")
    table.update_item(Key={"finding_id": finding_id}, UpdateExpression="SET remediation = :r",
                      ExpressionAttributeValues={":r": {"revoked_rules": [{
                          "rule_id": "sgr-1", "protocol": "-1", "from_port": 0, "to_port": 65535,
                          "cidr": "0.0.0.0/0", "description": None}]}})

    assert call({"finding_id": finding_id, "operation": "undo"}) == (409, {"error": "saved rule is not valid"})
    assert inbound(ec2, group) == []


# ---------- rejections ----------

@pytest.mark.parametrize("secret", [None, "", "wrong-secret"])
def test_bad_secret_is_401_without_reading(aws, secret, monkeypatch):
    monkeypatch.delenv("TABLE_FINDINGS")  # any read would fail with 500
    assert call({"finding_id": "sg_open_ssh#sg-0123456789abcdef0"}, secret=secret) == (
        401, {"error": "unauthorized"})


def test_empty_server_secret_fails_closed(aws, monkeypatch):
    monkeypatch.setenv("GUARDIAN_SECRET", "")
    assert call({}, secret="")[0] == 401


def test_non_post_is_405(aws):
    assert call({}, method="GET")[0] == 405


def test_direct_invoke_is_rejected(aws):
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group)

    result = handler.handler({"finding_id": finding_id}, None)

    assert result == {"error": "fix only accepts dashboard requests"}
    assert len(inbound(aws["ec2"], group)) == 1


@pytest.mark.parametrize(
    "event_kwargs, error",
    [
        ({"raw": "not json"}, "body must be a JSON object"),
        ({"raw": "[1, 2]"}, "body must be a JSON object"),
        ({"raw": json.dumps({"finding_id": "x" * 3000})}, "body too large"),
        ({"body": {"action_id": "a-1"}}, "action_id must look like act-<8 hex>"),
        ({"body": {"action_id": "act-0123abcd", "operation": "undo"}}, "action_id must be the only field"),
        ({"body": {"finding_id": "sg_open_ssh#sg-0123456789abcdef0", "group_id": "sg-1"}}, "unknown field: group_id"),
        ({"body": {"finding_id": "sg_open_rdp#sg-0123456789abcdef0"}}, "finding_id must look like sg_open_ssh#sg-<id>"),
        ({"body": {"finding_id": "sg_open_ssh#sg-XYZ"}}, "finding_id must look like sg_open_ssh#sg-<id>"),
        ({"body": {"finding_id": "sg_open_ssh#sg-0123456789abcdef0", "operation": "delete"}},
         "operation must be apply or undo"),
    ],
)
def test_bad_requests_are_400(aws, event_kwargs, error):
    resp = handler.handler(url_event(**event_kwargs), None)
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"]) == {"error": error}


def test_aws_failure_is_500_without_details(aws, monkeypatch):
    group = make_sg(aws["ec2"], "sg", [SSH_WORLD])
    finding_id = add_finding(aws["table"], group)

    def boom(ec2, sg_id):
        raise RuntimeError("arn:aws:ec2:us-east-1:123456789012:secret-detail")

    monkeypatch.setattr(handler, "_live_rules", boom)
    resp = handler.handler(url_event({"finding_id": finding_id}), None)
    assert resp["statusCode"] == 500
    assert json.loads(resp["body"]) == {"error": "fix failed"}
    assert resp["headers"] == {"Content-Type": "application/json"}  # no CORS headers


# ---------- pure logic ----------

def _rule(protocol="tcp", from_port=22, to_port=22, cidr="0.0.0.0/0", egress=False):
    key = "CidrIpv6" if ":" in cidr else "CidrIpv4"
    return {"SecurityGroupRuleId": "sgr-1", "IsEgress": egress, "IpProtocol": protocol,
            "FromPort": from_port, "ToPort": to_port, key: cidr}


@pytest.mark.parametrize(
    "rule, exposing",
    [
        (_rule(), True),
        (_rule(cidr="::/0"), True),
        (_rule("-1", -1, -1), True),
        (_rule(from_port=0, to_port=65535), True),
        (_rule(cidr="10.0.0.0/8"), False),
        (_rule(from_port=2222, to_port=2222), False),
        (_rule("udp"), False),
        (_rule(egress=True), False),
    ],
)
def test_ssh_exposing_rules(rule, exposing):
    assert bool(sg_fix.ssh_exposing_rules([rule])) is exposing


def test_split_exact():
    rules = sg_fix.ssh_exposing_rules([_rule(), _rule("-1", -1, -1), _rule(from_port=20, to_port=25)])
    exact, broad = sg_fix.split_exact(rules)
    assert len(exact) == 1 and len(broad) == 2


def test_manual_steps_are_short_and_name_the_rule():
    broad = sg_fix.ssh_exposing_rules([_rule("-1", -1, -1)])
    steps = sg_fix.manual_steps("sg-0abc12345", "web-sg", broad)
    assert any("all traffic" in s and "sgr-1" in s for s in steps)
    assert all(len(s) <= 300 for s in steps)


def test_to_ip_permissions_ipv4_and_ipv6():
    v4 = {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "0.0.0.0/0", "description": "d"}
    assert sg_fix.to_ip_permissions(v4) == [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                              "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "d"}]}]
    v6 = {**v4, "cidr": "::/0", "description": None}
    assert sg_fix.to_ip_permissions(v6)[0]["Ipv6Ranges"] == [{"CidrIpv6": "::/0"}]


@pytest.mark.parametrize(
    "rule",
    [
        {"protocol": "-1", "from_port": -1, "to_port": -1, "cidr": "0.0.0.0/0"},
        {"protocol": "tcp", "from_port": 0, "to_port": 65535, "cidr": "0.0.0.0/0"},
        {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": "10.0.0.0/8"},
        {"protocol": "tcp", "from_port": "x", "to_port": 22, "cidr": "0.0.0.0/0"},
        {"protocol": "tcp", "cidr": "0.0.0.0/0"},
    ],
)
def test_to_ip_permissions_rejects_anything_but_ssh(rule):
    with pytest.raises(ValueError):
        sg_fix.to_ip_permissions(rule)


# ---------- IAM: iam/fix-policy.json must match FixRole in infra/template.yaml ----------

def test_iam_policy_file_matches_template():
    assert_policy_file_matches("FixRole", "fix-policy.json")


def test_fix_role_follows_security_rules():
    doc = assert_role_follows_security_rules("FixRole")
    actions = sorted(a for s in doc["Statement"] for a in s["Action"])
    assert actions == sorted([
        "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules",
        "ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupIngress",
        "dynamodb:GetItem", "dynamodb:UpdateItem",
        "dynamodb:GetItem", "dynamodb:UpdateItem",
        "logs:CreateLogStream", "logs:PutLogEvents",
    ])
    proposals = next(s for s in doc["Statement"] if s.get("Sid") == "ApproveProposals")
    assert sub_string(proposals["Resource"]) == "${PendingActionsTable.Arn}"
    write = next(s for s in doc["Statement"] if "ec2:RevokeSecurityGroupIngress" in s["Action"])
    assert write["Condition"] == {"StringNotEquals": {"ec2:ResourceTag/guardian:role": "honeypot"}}
    assert all(r.endswith(("security-group/*", "security-group-rule/*")) for r in sub_string(write["Resource"]))
    ddb = next(s for s in doc["Statement"] if "dynamodb:UpdateItem" in s["Action"])
    assert sub_string(ddb["Resource"]) == "${FindingsTable.Arn}"


def test_fix_is_not_exposed_to_the_agent():
    from cfnlint.decode import decode

    from conftest import TEMPLATE

    template, _ = decode(str(TEMPLATE))
    assert "FixFunctionArn" not in template["Outputs"]
    text = TEMPLATE.read_text(encoding="utf-8")
    assert "FixFunction.Arn" not in text
    role, _ = template_role("FixRole")
    assert role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] == {"Service": "lambda.amazonaws.com"}


# ---------- approve an agent proposal (chat Approve button) ----------

def ssh_rule_ids(ec2, group_id):
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [group_id]}])
    return [r["SecurityGroupRuleId"] for r in rules["SecurityGroupRules"]
            if not r["IsEgress"] and r.get("FromPort") == 22 and r.get("CidrIpv4") == "0.0.0.0/0"]


def add_proposal(actions, finding_id, rule_ids, status="pending", action_id="act-0123abcd"):
    actions.put_item(Item={
        "action_id": action_id, "finding_id": finding_id, "proposed_by": "agent", "status": status,
        "plan": {"rule_ids": rule_ids, "steps": ["Remove rule"]},
    })
    return action_id


def test_approve_applies_the_plan_and_marks_the_proposal(aws):
    ec2, table, actions = aws["ec2"], aws["table"], aws["actions"]
    group = make_sg(ec2, "web", [SSH_WORLD, HTTPS_WORLD])
    finding_id = add_finding(table, group, status="pending")
    action_id = add_proposal(actions, finding_id, ssh_rule_ids(ec2, group))

    status, body = call({"action_id": action_id})

    assert status == 200 and body["result"] == "fixed"
    assert body["action_id"] == action_id and body["security_group"] == group
    assert inbound(ec2, group) == [("tcp", 443, 443, "0.0.0.0/0", None)]
    assert table.get_item(Key={"finding_id": finding_id})["Item"]["status"] == "fixed"
    action = actions.get_item(Key={"action_id": action_id})["Item"]
    assert action["status"] == "approved" and action["decided_by"] == "dashboard"
    assert action["applied_rules"] == [r["rule_id"] for r in body["revoked_rules"]]
    assert call({"action_id": action_id}) == (409, {"error": "proposal is approved"})


def test_approve_refuses_when_rules_changed_since_the_check(aws):
    ec2, table, actions = aws["ec2"], aws["table"], aws["actions"]
    group = make_sg(ec2, "web", [SSH_WORLD])
    finding_id = add_finding(table, group, status="pending")
    action_id = add_proposal(actions, finding_id, ["sgr-00000000000000000"])

    status, body = call({"action_id": action_id})

    assert status == 409 and "changed" in body["error"]
    assert len(inbound(ec2, group)) == 1
    assert actions.get_item(Key={"action_id": action_id})["Item"]["status"] == "pending"
    assert "fix_lock" not in table.get_item(Key={"finding_id": finding_id})["Item"]


def test_approve_refuses_proposals_guardian_cannot_apply(aws):
    group = make_sg(aws["ec2"], "web", [SSH_WORLD])
    other = add_proposal(aws["actions"], "honeypot_attacker#203.0.113.5", ["sgr-1"], action_id="act-00000001")
    no_plan = add_proposal(aws["actions"], add_finding(aws["table"], group), [], action_id="act-00000002")
    for action_id in (other, no_plan):
        assert call({"action_id": action_id}) == (409, {"error": "Guardian can't apply this proposal"})
    assert len(inbound(aws["ec2"], group)) == 1


def test_approve_unknown_proposal_is_404(aws):
    assert call({"action_id": "act-ffffffff"}) == (404, {"error": "proposal not found"})
