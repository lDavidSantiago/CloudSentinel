"""End to end with moto: scan -> findings -> fix -> rescan -> undo, the same calls the dashboard makes."""

import json

import boto3
import pytest
from moto import mock_aws

from conftest import load_handler, load_lambda_module

checks = load_lambda_module("scan", "checks")
scan = load_handler("scan")
load_lambda_module("fix", "sg_fix")
fix = load_handler("fix")
load_lambda_module("findings", "agent_view")
findings = load_handler("findings")

SECRET = "test-secret-value-1234"
SSH = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
HTTPS = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
ALL = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}


def _table(ddb, name, key, with_index):
    attrs = [{"AttributeName": key, "AttributeType": "S"}]
    kwargs = {"TableName": name, "KeySchema": [{"AttributeName": key, "KeyType": "HASH"}],
              "BillingMode": "PAY_PER_REQUEST"}
    if with_index:
        attrs += [{"AttributeName": "status", "AttributeType": "S"},
                  {"AttributeName": "created_at", "AttributeType": "S"}]
        kwargs["GlobalSecondaryIndexes"] = [{
            "IndexName": "status-index",
            "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"},
                          {"AttributeName": "created_at", "KeyType": "RANGE"}],
            "Projection": {"ProjectionType": "ALL"},
        }]
    kwargs["AttributeDefinitions"] = attrs
    return ddb.create_table(**kwargs)


@pytest.fixture
def account(monkeypatch):
    for k, v in {"TABLE_FINDINGS": "Findings", "TABLE_PENDING_ACTIONS": "PendingActions",
                 "TABLE_COUNTERS": "Counters", "GUARDIAN_SECRET": SECRET, "DAILY_AI_CALLS": "50"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(scan, "CHECKS", [("sg_open_ssh", checks.check_sg_open_ssh)])
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        _table(ddb, "Findings", "finding_id", True)
        _table(ddb, "PendingActions", "action_id", True)
        _table(ddb, "Counters", "counter_id", False)
        yield boto3.client("ec2", region_name="us-east-1")


def http(mod, method, body=None):
    event = {"version": "2.0", "headers": {"x-guardian-secret": SECRET, "content-type": "application/json"},
             "requestContext": {"http": {"method": method}}, "body": json.dumps(body) if body else ""}
    resp = mod.handler(event, None)
    return resp["statusCode"], json.loads(resp["body"])


def dashboard():
    status, body = http(findings, "GET")
    assert status == 200
    return body["score"], {f["finding_id"]: f for f in body["findings"]}


def ports(ec2, group_id):
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [group_id]}])
    return sorted((r["IpProtocol"], r.get("FromPort")) for r in rules["SecurityGroupRules"] if not r["IsEgress"])


def test_close_ssh_and_undo_from_the_dashboard(account):
    ec2 = account
    group = ec2.create_security_group(GroupName="prod-web", Description="web")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[SSH, HTTPS])
    finding_id = f"sg_open_ssh#{group}"

    assert http(scan, "POST")[0] == 200
    score, items = dashboard()
    assert score == 85 and items[finding_id]["status"] == "open" and items[finding_id]["action"] == "fix"

    status, body = http(fix, "POST", {"finding_id": finding_id})
    assert status == 200 and body["result"] == "fixed"
    assert ports(ec2, group) == [("tcp", 443)]  # SSH closed, HTTPS untouched
    score, items = dashboard()
    assert score == 100 and items[finding_id]["status"] == "fixed"
    assert items[finding_id]["approved_by"] == "dashboard"

    assert http(scan, "POST")[0] == 200  # rescan does not reopen it
    assert dashboard()[1][finding_id]["status"] == "fixed"
    assert http(fix, "POST", {"finding_id": finding_id})[0] == 409  # second apply

    status, body = http(fix, "POST", {"finding_id": finding_id, "operation": "undo"})
    assert status == 200 and body["result"] == "reopened"
    assert ports(ec2, group) == [("tcp", 22), ("tcp", 443)]
    score, items = dashboard()
    assert score == 85 and items[finding_id]["status"] == "open"
    assert [a["operation"] for a in items[finding_id]["audit"]] == ["apply", "undo"]
    assert "fix_lock" not in items[finding_id]

    assert http(scan, "POST")[0] == 200  # rescan still sees it open, can be fixed again
    assert http(fix, "POST", {"finding_id": finding_id})[0] == 200


def test_broad_rule_is_manual_end_to_end(account):
    ec2 = account
    group = ec2.create_security_group(GroupName="dev-box", Description="dev")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[ALL])
    finding_id = f"sg_open_ssh#{group}"

    http(scan, "POST")
    assert dashboard()[1][finding_id]["action"] == "manual"
    status, body = http(fix, "POST", {"finding_id": finding_id})
    assert status == 409 and body["result"] == "manual" and body["manual_steps"]
    assert ports(ec2, group) == [("-1", -1)]  # nothing changed ("all traffic" has FromPort -1)
    assert dashboard()[1][finding_id]["status"] == "open"


def test_honeypot_never_shows_up_and_cannot_be_fixed(account):
    ec2 = account
    group = ec2.create_security_group(
        GroupName="honeypot", Description="hp",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "guardian:role", "Value": "honeypot"}]}])["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[SSH])
    http(scan, "POST")
    assert f"sg_open_ssh#{group}" not in dashboard()[1]
    assert http(fix, "POST", {"finding_id": f"sg_open_ssh#{group}"})[0] == 404
    assert ports(ec2, group) == [("tcp", 22)]
