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
)

# handler.py does "from checks import ...", so checks is registered first under that name.
checks = load_lambda_module("scan", "checks")
handler = load_handler("scan")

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


def create_findings_table(ddb):
    """Same table as infra/template.yaml, including status-index (the scan queries it)."""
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
def aws_all(monkeypatch):
    """moto account with every check enabled."""
    monkeypatch.setenv("TABLE_FINDINGS", TABLE)
    monkeypatch.setenv("GUARDIAN_SECRET", SECRET)
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        table = create_findings_table(ddb)
        yield {
            "ec2": boto3.client("ec2", region_name="us-east-1"),
            "s3": boto3.client("s3", region_name="us-east-1"),
            "iam": boto3.client("iam", region_name="us-east-1"),
            "table": table,
        }


@pytest.fixture
def aws(aws_all, monkeypatch):
    """Only the SSH check, so the issue #1 tests count exactly their own findings."""
    monkeypatch.setattr(handler, "CHECKS", [("sg_open_ssh", checks.check_sg_open_ssh)])
    yield aws_all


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
    # CORS is set on the Function URL, never in the handler (it would be duplicated).
    assert "Access-Control-Allow-Origin" not in resp["headers"]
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


# ---------- IAM: iam/scan-policy.json must match ScanRole in infra/template.yaml ----------

def test_iam_policy_file_matches_template():
    assert_policy_file_matches("ScanRole", "scan-policy.json")


def test_scan_role_follows_security_rules():
    doc = assert_role_follows_security_rules("ScanRole")
    writes = sorted(a for s in doc["Statement"] for a in s["Action"] if a.startswith("dynamodb:"))
    assert writes == ["dynamodb:Query", "dynamodb:UpdateItem"]
    query = next(s for s in doc["Statement"] if "dynamodb:Query" in s["Action"])
    assert sub_string(query["Resource"]).endswith("/index/status-index")


# ---------- new checks (detect / not detect), pure helpers ----------

from datetime import datetime, timedelta, timezone  # noqa: E402
from decimal import Decimal  # noqa: E402

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)
HONEYPOT_TAGS = [{"Key": "guardian:role", "Value": "honeypot"}]
RDP_WORLD = [{"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]


def test_sg_open_rdp_detects_and_ignores_ssh_only():
    group = {"GroupId": "sg-1", "GroupName": "win", "IpPermissions": RDP_WORLD}
    finding = checks.sg_open_rdp_finding(group)
    assert finding["finding_id"] == "sg_open_rdp#sg-1"
    assert finding["evidence"]["port"] == 3389
    assert finding["severity"] == "high" and finding["action"] == "fix"
    assert checks.sg_open_rdp_finding({"GroupId": "sg-2", "IpPermissions": SSH_WORLD}) is None
    assert checks.sg_open_rdp_finding({**group, "Tags": HONEYPOT_TAGS}) is None


@pytest.mark.parametrize(
    "perm",
    [
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 20, "ToPort": 23, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
    ],
)
def test_ssh_through_a_broad_rule_is_manual(perm):
    # Requirement 4.3 (approval-fixer): the fix Lambda never revokes broad rules.
    exact = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    finding = checks.sg_open_ssh_finding({"GroupId": "sg-1", "IpPermissions": [exact, perm]})
    assert finding["action"] == "manual"
    assert checks.sg_open_ssh_finding({"GroupId": "sg-1", "IpPermissions": [exact]})["action"] == "fix"


@pytest.mark.parametrize(
    "policy_public, acl_public, bpa, expected",
    [
        (True, False, None, True),
        (False, True, None, True),
        (False, False, None, False),
        (True, True, {f: True for f in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}, False),
        (True, False, {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}, True),
    ],
)
def test_s3_public_rules(policy_public, acl_public, bpa, expected):
    finding = checks.s3_public_finding("b", policy_public, acl_public, bpa)
    assert (finding is not None) is expected
    if finding:
        assert finding["severity"] == "critical" and finding["action"] == "fix"


def test_acl_is_public():
    assert checks.acl_is_public([{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}}])
    assert not checks.acl_is_public([{"Grantee": {"ID": "owner"}}])


def test_root_no_mfa():
    finding = checks.root_no_mfa_finding({"AccountMFAEnabled": 0}, "123456789012")
    assert finding["finding_id"] == "root_no_mfa#123456789012"
    assert finding["action"] == "manual"
    assert finding["explanation"]["fix_steps"]
    assert checks.root_no_mfa_finding({"AccountMFAEnabled": 1}, "123456789012") is None


def test_old_access_key():
    key = {"AccessKeyId": "AKIAOLD", "UserName": "ana", "Status": "Active", "CreateDate": NOW - timedelta(days=120)}
    finding = checks.old_access_key_finding(key, NOW, 90)
    assert finding["finding_id"] == "old_access_key#AKIAOLD"
    assert finding["evidence"]["age_days"] == 120
    assert checks.old_access_key_finding({**key, "CreateDate": NOW - timedelta(days=10)}, NOW, 90) is None
    assert checks.old_access_key_finding({**key, "Status": "Inactive"}, NOW, 90) is None
    # KEY_AGE_DAYS = 0 (demo): every active key is reported.
    assert checks.old_access_key_finding({**key, "CreateDate": NOW}, NOW, 0) is not None


def _instance(**extra):
    base = {"InstanceId": "i-1", "InstanceType": "t3.micro", "State": {"Name": "running"},
            "LaunchTime": NOW - timedelta(days=3), "Tags": [{"Key": "Name", "Value": "old-test"}]}
    return {**base, **extra}


def test_ec2_idle():
    finding = checks.ec2_idle_finding(_instance(), 1.2, NOW)
    assert finding["finding_id"] == "ec2_idle#i-1"
    assert finding["resource_name"] == "old-test"
    assert finding["severity"] == "cost" and finding["action"] == "fix"
    assert finding["monthly_cost"] == Decimal("7.59")  # 0.0104 * 730
    assert checks.ec2_idle_finding(_instance(), 40.0, NOW) is None  # busy
    assert checks.ec2_idle_finding(_instance(), None, NOW) is None  # no CPU data
    assert checks.ec2_idle_finding(_instance(LaunchTime=NOW - timedelta(hours=2)), 1.0, NOW) is None  # too new
    assert checks.ec2_idle_finding(_instance(Tags=HONEYPOT_TAGS), 1.0, NOW) is None
    unknown = checks.ec2_idle_finding(_instance(InstanceType="x9.huge"), 1.0, NOW)
    assert unknown["monthly_cost"] is None and unknown["evidence"]["price_known"] is False


def test_ebs_unattached():
    volume = {"VolumeId": "vol-1", "State": "available", "Size": 100, "VolumeType": "gp3"}
    finding = checks.ebs_unattached_finding(volume)
    assert finding["monthly_cost"] == Decimal("8.00")
    assert finding["action"] == "manual"
    assert checks.ebs_unattached_finding({**volume, "State": "in-use"}) is None
    assert checks.ebs_unattached_finding({**volume, "Tags": HONEYPOT_TAGS}) is None


def test_eip_unused():
    address = {"AllocationId": "eipalloc-1", "PublicIp": "198.51.100.7"}
    finding = checks.eip_unused_finding(address)
    assert finding["finding_id"] == "eip_unused#eipalloc-1"
    assert finding["monthly_cost"] == Decimal("3.65")
    assert finding["action"] == "manual"
    assert checks.eip_unused_finding({**address, "AssociationId": "eipassoc-1"}) is None
    assert checks.eip_unused_finding({**address, "Tags": HONEYPOT_TAGS}) is None


# ---------- new checks against moto ----------

class FakeCloudWatch:
    """moto does not produce EC2 CPU metrics; return a fixed average per instance."""

    def __init__(self, cpu):
        self.cpu = cpu

    def get_metric_data(self, MetricDataQueries, **kwargs):
        results = []
        for q in MetricDataQueries:
            value = self.cpu.get(q["Label"])
            results.append({"Label": q["Label"], "Values": [] if value is None else [value]})
        return {"MetricDataResults": results}


def _clients(aws_all, cpu=None, key_age_days=90):
    return {
        "ec2": aws_all["ec2"],
        "s3": aws_all["s3"],
        "s3control": boto3.client("s3control", region_name="us-east-1"),
        "iam": aws_all["iam"],
        "cloudwatch": FakeCloudWatch(cpu or {}),
        "account_id": "123456789012",
        "key_age_days": key_age_days,
        "now": NOW + timedelta(days=30),
    }


def test_moto_rdp_ebs_eip_and_honeypot_skip(aws_all):
    ec2 = aws_all["ec2"]
    rdp = make_sg(ec2, "win-sg", RDP_WORLD)
    make_sg(ec2, "honeypot-rdp", RDP_WORLD, tags=HONEYPOT_TAGS)
    volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, VolumeType="gp2")["VolumeId"]
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, VolumeType="gp2",
                      TagSpecifications=[{"ResourceType": "volume", "Tags": HONEYPOT_TAGS}])
    eip = ec2.allocate_address(Domain="vpc")["AllocationId"]

    summary = handler.run_scan(_clients(aws_all), aws_all["table"], [
        ("sg_open_rdp", checks.check_sg_open_rdp),
        ("ebs_unattached", checks.check_ebs_unattached),
        ("eip_unused", checks.check_eip_unused),
    ])

    ids = {f["finding_id"] for f in summary["findings"]}
    assert ids == {f"sg_open_rdp#{rdp}", f"ebs_unattached#{volume}", f"eip_unused#{eip}"}
    item = aws_all["table"].get_item(Key={"finding_id": f"ebs_unattached#{volume}"})["Item"]
    assert item["monthly_cost"] == Decimal("2.00")
    assert item["explanation"]["fix_steps"]


def test_moto_s3_public_bucket(aws_all):
    s3 = aws_all["s3"]
    s3.create_bucket(Bucket="private-bucket")
    s3.create_bucket(Bucket="public-bucket")
    s3.put_bucket_policy(Bucket="public-bucket", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                       "Resource": "arn:aws:s3:::public-bucket/*"}],
    }))

    found = checks.check_s3_public(_clients(aws_all))

    assert [f["finding_id"] for f in found] == ["s3_public#public-bucket"]


def test_moto_root_and_old_keys(aws_all):
    iam = aws_all["iam"]
    iam.create_user(UserName="ana")
    key = iam.create_access_key(UserName="ana")["AccessKey"]["AccessKeyId"]
    clients = _clients(aws_all)

    assert [f["finding_id"] for f in checks.check_old_access_key(clients)] == []  # 30 days < 90
    assert [f["finding_id"] for f in checks.check_old_access_key({**clients, "key_age_days": 0})] == [
        f"old_access_key#{key}"
    ]
    assert [f["type"] for f in checks.check_root_no_mfa(clients)] == ["root_no_mfa"]


def test_moto_ec2_idle(aws_all):
    ec2 = aws_all["ec2"]
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    idle, busy = [i["InstanceId"] for i in ec2.run_instances(
        ImageId=image, InstanceType="t3.micro", MinCount=2, MaxCount=2)["Instances"]]
    ec2.run_instances(ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                      TagSpecifications=[{"ResourceType": "instance", "Tags": HONEYPOT_TAGS}])

    found = checks.check_ec2_idle(_clients(aws_all, cpu={idle: 0.5, busy: 60.0}))

    assert [f["finding_id"] for f in found] == [f"ec2_idle#{idle}"]


def test_failing_check_does_not_stop_the_others(aws_all):
    group = make_sg(aws_all["ec2"], "prod-web-sg", SSH_WORLD)

    def broken(_clients):
        raise RuntimeError("AccessDenied on something")

    summary = handler.run_scan(_clients(aws_all), aws_all["table"], [
        ("s3_public", broken),
        ("sg_open_ssh", checks.check_sg_open_ssh),
    ])

    assert summary["errors"] == {"s3_public": "AccessDenied on something"}
    assert [f["finding_id"] for f in summary["findings"]] == [f"sg_open_ssh#{group}"]


def test_http_hides_check_error_details(aws_all, monkeypatch):
    def broken(_clients):
        raise RuntimeError("arn:aws:iam::123456789012:role/secret-name")

    monkeypatch.setattr(handler, "CHECKS", [("s3_public", broken)])
    body = json.loads(handler.handler(url_event(SECRET), None)["body"])
    assert body["errors"] == ["s3_public"]


def test_problem_fixed_outside_guardian_is_resolved(aws_all):
    ec2 = aws_all["ec2"]
    group = make_sg(ec2, "prod-web-sg", SSH_WORLD)
    only_ssh = [("sg_open_ssh", checks.check_sg_open_ssh)]
    handler.run_scan(_clients(aws_all), aws_all["table"], only_ssh)

    ec2.revoke_security_group_ingress(GroupId=group, IpPermissions=SSH_WORLD)
    summary = handler.run_scan(_clients(aws_all), aws_all["table"], only_ssh)

    assert summary["results"] == {"resolved": 1}
    item = aws_all["table"].get_item(Key={"finding_id": f"sg_open_ssh#{group}"})["Item"]
    assert item["status"] == "fixed" and item["resolved_by"] == "scan"


def test_failed_check_does_not_resolve_its_findings(aws_all):
    group = make_sg(aws_all["ec2"], "prod-web-sg", SSH_WORLD)
    handler.run_scan(_clients(aws_all), aws_all["table"], [("sg_open_ssh", checks.check_sg_open_ssh)])

    def broken(_clients):
        raise RuntimeError("throttled")

    handler.run_scan(_clients(aws_all), aws_all["table"], [("sg_open_ssh", broken)])

    item = aws_all["table"].get_item(Key={"finding_id": f"sg_open_ssh#{group}"})["Item"]
    assert item["status"] == "open"


def test_full_scan_runs_every_check_without_errors(aws_all):
    result = handler.handler({}, None)
    assert result["errors"] == {}
    assert {t for t, _ in handler.CHECKS} == {
        "sg_open_ssh", "sg_open_rdp", "s3_public", "root_no_mfa",
        "old_access_key", "ec2_idle", "ebs_unattached", "eip_unused",
    }
