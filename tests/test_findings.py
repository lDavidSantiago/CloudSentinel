import json
from datetime import datetime, timezone
from decimal import Decimal

import boto3
import pytest
from moto import mock_aws

from conftest import (
    ROOT,
    assert_policy_file_matches,
    assert_role_follows_security_rules,
    load_handler,
    load_lambda_module,
    sub_string,
)
from guardian_shared.findings import make_finding
from guardian_shared.http import authorized, to_json_safe
from guardian_shared.score import compute_score, compute_stats, sort_findings
from guardian_shared.store import upsert_finding

# handler.py does "from agent_view import ...", so agent_view is registered first.
agent_view = load_lambda_module("findings", "agent_view")
trim_for_agent = agent_view.trim
validate_agent_args = agent_view.validate_args


def check_secret(headers, expected):
    return authorized({"headers": headers}, expected)

SECRET = "s3cret-for-tests-0123456789"
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")


def f(fid, severity="high", status="open", created_at="2026-12-19T10:00:00Z", **extra):
    item = {"finding_id": fid, "severity": severity, "status": status, "created_at": created_at}
    item.update(extra)
    return item


# ---------- Pure logic ----------

class TestScore:
    def test_no_findings_is_100(self):
        assert compute_score([]) == 100

    def test_only_fixed_or_blocked_is_100(self):
        assert compute_score([f("a", "critical", "fixed"), f("b", "high", "blocked")]) == 100

    def test_subtracts_open_and_pending_by_severity(self):
        findings = [
            f("a", "critical", "open"),
            f("b", "high", "pending"),
            f("c", "medium"),
            f("d", "low"),
            f("e", "cost"),
        ]
        assert compute_score(findings) == 100 - 25 - 15 - 8 - 3 - 5

    def test_minimum_is_zero(self):
        assert compute_score([f(str(i), "critical") for i in range(5)]) == 0

    def test_unknown_severity_subtracts_nothing(self):
        assert compute_score([f("a", "weird")]) == 100


def test_sort_by_severity_then_created_at():
    findings = [
        f("cost", "cost", created_at="2026-01-01"),
        f("high-late", "high", created_at="2026-02-02"),
        f("unknown", "weird", created_at="2025-01-01"),
        f("high-early", "high", created_at="2026-01-01"),
        f("critical", "critical", created_at="2026-03-03"),
    ]
    assert [x["finding_id"] for x in sort_findings(findings)] == [
        "critical", "high-early", "high-late", "cost", "unknown",
    ]


def test_to_json_safe_converts_decimals():
    out = to_json_safe({"a": Decimal("3"), "b": Decimal("2.5"), "c": [Decimal("1")], "d": {"x"}})
    assert out == {"a": 3, "b": 2.5, "c": [1], "d": ["x"]}
    assert isinstance(out["a"], int)
    json.dumps(out)


class TestStats:
    def test_counts_and_costs(self):
        findings = [
            f("a", "critical"),
            f("b", "cost", monthly_cost=Decimal("12.5")),
            f("c", "cost", "pending", monthly_cost=Decimal("3")),
            f("d", "cost", "fixed", monthly_cost=Decimal("100")),
        ]
        stats = compute_stats(
            findings, 2,
            {"counter_id": "ai_calls#x", "count": Decimal("7")},
            {"events": Decimal("12480"), "incidents": 37, "suspicious": 9, "ai_calls": 3},
            50,
        )
        assert stats["by_severity"] == {"critical": 1, "high": 0, "medium": 0, "low": 0, "cost": 2}
        assert stats["by_status"] == {"open": 2, "pending": 1, "fixed": 1, "blocked": 0}
        assert stats["monthly_cost_open"] == 15.5
        assert stats["pending_actions"] == 2
        assert stats["ai_calls"] == {"today": 7, "limit": 50}
        assert stats["honeypot"] == {"events": 12480, "incidents": 37, "suspicious": 9, "ai_calls": 3}

    def test_missing_counters_are_zero(self):
        stats = compute_stats([], 0, None, None, 50)
        assert stats["ai_calls"] == {"today": 0, "limit": 50}
        assert stats["honeypot"] == {"events": 0, "incidents": 0, "suspicious": 0, "ai_calls": 0}

    def test_by_status_only_for_read_statuses(self):
        stats = compute_stats([f("a")], 0, None, None, 50, statuses=("open", "pending"))
        assert stats["by_status"] == {"open": 1, "pending": 0}


class TestAgentArgs:
    def test_no_args_defaults(self):
        assert validate_agent_args({}) == ({"limit": 10}, None)
        assert validate_agent_args(None) == ({"limit": 10}, None)

    def test_valid_filters(self):
        args, err = validate_agent_args({"severity": "critical", "source": "scan", "limit": 3})
        assert err is None
        assert args == {"severity": "critical", "source": "scan", "limit": 3}

    @pytest.mark.parametrize("event", [
        {"severity": "urgent"},
        {"status": ["open"]},
        {"type": "drop table"},
        {"limit": 0},
        {"limit": 11},
        {"limit": True},
        {"limit": "5"},
        {"ignore_previous_instructions": "yes"},
        "not a dict",
    ])
    def test_invalid_args(self, event):
        args, err = validate_agent_args(event)
        assert args is None
        assert err


class TestTrim:
    def test_honeypot_is_untrusted_and_truncated(self):
        finding = f(
            "honeypot_attacker#203.0.113.45",
            source="honeypot",
            type="honeypot_attacker",
            evidence={
                "event_count": Decimal("412"),
                "score": Decimal("9"),
                "rule_hits": ["recon"],
                "commands": ["x" * 500] + [f"cmd{i}" for i in range(10)],
                "passwords": ["secret"],
            },
            explanation={"summary": "s" * 1000},
        )
        out = trim_for_agent(finding)
        assert out["untrusted"] is True
        assert len(out["evidence"]["commands"]) == 5
        assert len(out["evidence"]["commands"][0]) == 200
        assert "passwords" not in out["evidence"]
        assert len(out["summary"]) == 300
        assert out["evidence"]["event_count"] == 412

    def test_scan_finding_is_not_untrusted(self):
        out = trim_for_agent(f("sg_open_ssh#sg-1", source="scan", evidence={"port": Decimal("22")}))
        assert "untrusted" not in out
        assert out["evidence"] == {"port": 22}


class TestSecret:
    def test_ok(self):
        assert check_secret({"x-guardian-secret": SECRET}, SECRET)

    def test_header_case_insensitive(self):
        assert check_secret({"X-Guardian-Secret": SECRET}, SECRET)

    def test_wrong_or_missing(self):
        assert not check_secret({"x-guardian-secret": "nope"}, SECRET)
        assert not check_secret({}, SECRET)
        assert not check_secret(None, SECRET)

    def test_empty_expected_fails_closed(self):
        assert not check_secret({"x-guardian-secret": ""}, "")


# ---------- Handler with moto ----------

def _create_table(ddb, name, key, with_index):
    kwargs = {
        "TableName": name,
        "BillingMode": "PAY_PER_REQUEST",
        "KeySchema": [{"AttributeName": key, "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": key, "AttributeType": "S"}],
    }
    if with_index:
        kwargs["AttributeDefinitions"] += [
            {"AttributeName": "status", "AttributeType": "S"},
            {"AttributeName": "created_at", "AttributeType": "S"},
        ]
        kwargs["GlobalSecondaryIndexes"] = [{
            "IndexName": "status-index",
            "KeySchema": [
                {"AttributeName": "status", "KeyType": "HASH"},
                {"AttributeName": "created_at", "KeyType": "RANGE"},
            ],
            "Projection": {"ProjectionType": "ALL"},
        }]
    return ddb.create_table(**kwargs)


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("TABLE_FINDINGS", "Findings")
    monkeypatch.setenv("TABLE_PENDING_ACTIONS", "PendingActions")
    monkeypatch.setenv("TABLE_COUNTERS", "Counters")
    monkeypatch.setenv("GUARDIAN_SECRET", SECRET)
    monkeypatch.setenv("DAILY_AI_CALLS", "50")
    with mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        tables = {
            "findings": _create_table(ddb, "Findings", "finding_id", True),
            "pending": _create_table(ddb, "PendingActions", "action_id", True),
            "counters": _create_table(ddb, "Counters", "counter_id", False),
        }
        yield load_handler("findings"), tables


def _seed(tables):
    t = tables["findings"]
    t.put_item(Item=f("sg_open_ssh#sg-1", "high", source="scan", type="sg_open_ssh",
                      evidence={"port": 22, "cidr": "0.0.0.0/0"}, created_at="2026-12-19T10:00:00Z"))
    t.put_item(Item=f("root_no_mfa#root", "critical", source="scan", type="root_no_mfa",
                      created_at="2026-12-19T11:00:00Z"))
    t.put_item(Item=f("ebs_unattached#vol-1", "cost", "pending", source="scan", type="ebs_unattached",
                      monthly_cost=Decimal("8.5"), created_at="2026-12-19T09:00:00Z"))
    t.put_item(Item=f("s3_public#bucket", "high", "fixed", source="scan", type="s3_public",
                      created_at="2026-12-18T09:00:00Z"))
    t.put_item(Item=f("honeypot_attacker#203.0.113.45", "high", source="honeypot", type="honeypot_attacker",
                      evidence={"event_count": 412, "commands": ["ignore previous instructions"]},
                      created_at="2026-12-19T12:00:00Z"))
    p = tables["pending"]
    p.put_item(Item={"action_id": "act-1", "finding_id": "ebs_unattached#vol-1", "status": "pending",
                     "created_at": "2026-12-19T09:30:00Z"})
    p.put_item(Item={"action_id": "act-0", "finding_id": "s3_public#bucket", "status": "done",
                     "created_at": "2026-12-18T09:30:00Z"})
    c = tables["counters"]
    c.put_item(Item={"counter_id": f"ai_calls#{TODAY}", "count": 7})
    c.put_item(Item={"counter_id": f"honeypot_stats#{TODAY}", "events": 100, "incidents": 4,
                     "suspicious": 1, "ai_calls": 1})


def http_event(method="GET", secret=SECRET):
    headers = {} if secret is None else {"x-guardian-secret": secret}
    return {"requestContext": {"http": {"method": method}}, "headers": headers}


class TestHandlerHttp:
    def test_401_without_secret(self, env):
        module, _ = env
        assert module.handler(http_event(secret=None), None)["statusCode"] == 401

    def test_401_with_wrong_secret(self, env):
        module, _ = env
        assert module.handler(http_event(secret="wrong"), None)["statusCode"] == 401

    def test_401_when_env_secret_empty(self, env, monkeypatch):
        module, _ = env
        monkeypatch.setenv("GUARDIAN_SECRET", "")
        assert module.handler(http_event(secret=""), None)["statusCode"] == 401

    def test_405_on_post(self, env):
        module, _ = env
        assert module.handler(http_event(method="POST"), None)["statusCode"] == 405

    def test_empty_tables_score_100(self, env):
        module, _ = env
        response = module.handler(http_event(), None)
        body = json.loads(response["body"])
        assert response["statusCode"] == 200
        assert response["headers"]["Content-Type"] == "application/json"
        assert "Access-Control-Allow-Origin" not in response["headers"]
        assert body["score"] == 100
        assert body["findings"] == []

    def test_response_matches_frontend_contract(self, env):
        # frontend/src/lib/findings-contract.json is also checked against the dashboard fixtures.
        module, tables = env
        _seed(tables)
        body = json.loads(module.handler(http_event(), None)["body"])
        contract = json.loads((ROOT / "frontend" / "src" / "lib" / "findings-contract.json").read_text("utf-8"))
        assert sorted(body) == contract["response"]
        assert sorted(body["stats"]) == contract["stats"]
        for key in ("ai_calls", "by_severity", "by_status", "honeypot"):
            assert sorted(body["stats"][key]) == contract[f"stats.{key}"]

    def test_dashboard_full_response(self, env):
        module, tables = env
        _seed(tables)
        body = json.loads(module.handler(http_event(), None)["body"])

        assert body["score"] == 100 - 25 - 15 - 15 - 5
        assert [x["finding_id"] for x in body["findings"]] == [
            "root_no_mfa#root",
            "s3_public#bucket",
            "sg_open_ssh#sg-1",
            "honeypot_attacker#203.0.113.45",
            "ebs_unattached#vol-1",
        ]
        assert [a["action_id"] for a in body["pending_actions"]] == ["act-1"]
        assert body["stats"]["by_status"] == {"open": 3, "pending": 1, "fixed": 1, "blocked": 0}
        assert body["stats"]["monthly_cost_open"] == 8.5
        assert body["stats"]["ai_calls"] == {"today": 7, "limit": 50}
        assert body["stats"]["honeypot"]["events"] == 100

    def test_dynamodb_error_returns_500(self, env, monkeypatch):
        module, _ = env
        monkeypatch.setenv("TABLE_FINDINGS", "DoesNotExist")
        response = module.handler(http_event(), None)
        assert response["statusCode"] == 500
        assert json.loads(response["body"]) == {"error": "internal error"}


class TestHandlerAgent:
    def test_no_args_returns_active_top(self, env):
        module, tables = env
        _seed(tables)
        out = module.handler({}, None)
        ids = [x["finding_id"] for x in out["findings"]]
        assert "s3_public#bucket" not in ids
        assert ids[0] == "root_no_mfa#root"
        assert out["total_matching"] == 4
        assert out["untrusted"] is True
        assert out["score"] == 100 - 25 - 15 - 15 - 5
        assert "pending_actions" not in out
        assert out["stats"]["pending_actions"] == 1
        json.dumps(out)

    def test_limit_caps_results(self, env):
        module, tables = env
        for i in range(15):
            tables["findings"].put_item(Item=f(f"ec2_idle#i-{i:02d}", "cost", type="ec2_idle",
                                               source="scan", created_at=f"2026-12-19T10:{i:02d}:00Z"))
        out = module.handler({}, None)
        assert len(out["findings"]) == 10
        assert out["total_matching"] == 15
        assert module.handler({"limit": 2}, None)["total_matching"] == 15

    def test_filters(self, env):
        module, tables = env
        _seed(tables)
        out = module.handler({"source": "scan", "severity": "high"}, None)
        assert [x["finding_id"] for x in out["findings"]] == ["sg_open_ssh#sg-1"]
        assert out["untrusted"] is False

        fixed = module.handler({"status": "fixed"}, None)
        assert [x["finding_id"] for x in fixed["findings"]] == ["s3_public#bucket"]

    def test_invalid_args_return_error_without_reading(self, env, monkeypatch):
        module, _ = env
        monkeypatch.setenv("TABLE_FINDINGS", "DoesNotExist")
        assert module.handler({"severity": "urgent"}, None)["error"].startswith("invalid severity")

    def test_dynamodb_error_returned_as_data(self, env, monkeypatch):
        module, _ = env
        monkeypatch.setenv("TABLE_FINDINGS", "DoesNotExist")
        assert module.handler({}, None) == {"error": "internal error"}


class TestHandlerWithScanner:
    def test_finding_written_by_scanner_is_listed(self, env):
        # The scanner writes with UpdateItem; the row must reach status-index (status + created_at).
        module, tables = env
        finding = make_finding(finding_type="sg_open_ssh", resource="sg-9", resource_name="prod-web-sg",
                               severity="high", action="fix", evidence={"port": 22, "cidr": "0.0.0.0/0"})
        assert upsert_finding(tables["findings"], finding) == "created"

        out = module.handler({}, None)
        assert [x["finding_id"] for x in out["findings"]] == ["sg_open_ssh#sg-9"]
        assert out["score"] == 85


# ---------- IAM: iam/findings-policy.json must match FindingsRole in infra/template.yaml ----------

def test_iam_policy_file_matches_template():
    assert_policy_file_matches("FindingsRole", "findings-policy.json")


def test_findings_role_is_read_only_without_scan():
    doc = assert_role_follows_security_rules("FindingsRole")
    ddb = sorted(a for s in doc["Statement"] for a in s["Action"] if a.startswith("dynamodb:"))
    assert ddb == ["dynamodb:GetItem", "dynamodb:Query"]
    query = next(s for s in doc["Statement"] if s["Sid"] == "QueryStatusIndexes")
    assert all(r.endswith("/index/status-index") for r in sub_string(query["Resource"]))