"""Honeypot collector Lambda (EventBridge rule, every 2 minutes).

1. Takes a lease on Counters collector_checkpoint so two runs never overlap.
2. Reads only closed 10-minute windows from the honeypot log group (FilterLogEvents),
   starting at the checkpoint, with a cap on events and on time per run.
3. Groups events by (src_ip, window), scores each incident with rules.py.
4. Score > 0: create/update honeypot_attacker#<ip> with UpdateItem (status and created_at
   always set, existing status never changed). Score 0 (brute force) only counts in stats.
5. Score >= 5: explanation from ExplanationCache (fp#<fingerprint>) or one Haiku call.
6. ADD the run's numbers to honeypot_stats#<date>.

Direct invoke (agent or console) gets the same small summary; errors come back as data.
Logs carry counts only, never attacker-written text.
"""

import os
import time
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

import explain
from fingerprint import cache_key, fingerprint, fixed_explanation
from guardian_shared.findings import finding_title
from guardian_shared.http import log
from rules import (
    SUSPICIOUS_SCORE,
    WINDOW_MS,
    build_evidence,
    group_incidents,
    iso,
    parse_event,
    rule_hits,
    score,
    severity,
    trimmed_commands,
    window_start,
)

CHECKPOINT_KEY = {"counter_id": "collector_checkpoint"}
INGEST_LAG_MS = 60 * 1000  # windows must be closed this long before they are read
LEASE_MS = 90 * 1000  # longer than the Lambda timeout (60 s)
TIME_BUDGET_S = 40  # stop starting new windows after this
MAX_EVENTS_PER_WINDOW = 5000
MAX_AI_CALLS_PER_RUN = 3
DEFAULT_DAILY_AI_CALLS = 50


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


# ---------------------------------------------------------------- checkpoint + lease

def acquire_lease(counters, now_ms: int) -> int | None:
    """Take the lease. Returns the checkpoint (processed_until ms), 0 if none, None if busy."""
    try:
        resp = counters.update_item(
            Key=CHECKPOINT_KEY,
            UpdateExpression="SET lease_until = :until",
            ConditionExpression="attribute_not_exists(lease_until) OR lease_until < :now",
            ExpressionAttributeValues={":until": now_ms + LEASE_MS, ":now": now_ms},
            ReturnValues="ALL_NEW",
        )
    except ClientError as err:
        if err.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return None
        raise
    return int(resp["Attributes"].get("processed_until", 0))


def save_checkpoint(counters, processed_until: int) -> None:
    counters.update_item(
        Key=CHECKPOINT_KEY,
        UpdateExpression="SET processed_until = :p",
        ExpressionAttributeValues={":p": processed_until},
    )


def release_lease(counters) -> None:
    counters.update_item(Key=CHECKPOINT_KEY, UpdateExpression="REMOVE lease_until")


# ---------------------------------------------------------------- reading

def read_window(logs, log_group: str, start_ms: int, end_ms: int) -> tuple[list[dict], bool]:
    """Raw CloudWatch events with start <= timestamp < end. Second value: cap reached."""
    kwargs = {"logGroupName": log_group, "startTime": start_ms, "endTime": end_ms - 1}
    events = []
    while True:
        resp = logs.filter_log_events(**kwargs)
        events.extend(resp.get("events", []))
        if len(events) >= MAX_EVENTS_PER_WINDOW:
            return events[:MAX_EVENTS_PER_WINDOW], True
        token = resp.get("nextToken")
        if not token or token == kwargs.get("nextToken"):
            return events, False
        kwargs["nextToken"] = token


# ---------------------------------------------------------------- findings

_NAMES = {
    "#type": "type",
    "#source": "source",
    "#resource": "resource",
    "#severity": "severity",
    "#action": "action",
    "#status": "status",
    "#evidence": "evidence",
}

_REPLACE = (
    "SET #type = :type, title = :title, #source = :source, #resource = :resource, #severity = :severity,"
    " #action = :action, #evidence = :evidence, explanation = :explanation,"
    " updated_at = :now, last_seen = :last,"
    " #status = if_not_exists(#status, :open),"
    " created_at = if_not_exists(created_at, :now),"
    " first_seen = if_not_exists(first_seen, :first),"
    " monthly_cost = if_not_exists(monthly_cost, :null),"
    " fixed_at = if_not_exists(fixed_at, :null),"
    " approved_by = if_not_exists(approved_by, :null),"
    " nacl_rule_number = if_not_exists(nacl_rule_number, :null),"
    " blocked_at = if_not_exists(blocked_at, :null)"
    " ADD incident_count :one"
)


def store_incident(findings, ip: str, evidence: dict, explanation: dict, now: str) -> bool:
    """True if this incident became the finding's evidence; False if a worse one is kept."""
    key = {"finding_id": f"honeypot_attacker#{ip}"}
    try:
        findings.update_item(
            Key=key,
            UpdateExpression=_REPLACE,
            ConditionExpression=(
                "attribute_not_exists(finding_id) OR attribute_not_exists(#evidence.score)"
                " OR #evidence.score <= :score"
            ),
            ExpressionAttributeNames=_NAMES,
            ExpressionAttributeValues={
                ":type": "honeypot_attacker",
                ":title": finding_title("honeypot_attacker"),
                ":source": "honeypot",
                ":resource": ip,
                ":severity": severity(evidence["score"]),
                ":action": "block",
                ":evidence": evidence,
                ":explanation": explanation,
                ":now": now,
                ":last": evidence["last_seen"],
                ":first": evidence["first_seen"],
                ":open": "open",
                ":null": None,
                ":one": 1,
                ":score": evidence["score"],
            },
        )
        return True
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
    # A worse incident is already stored: keep its evidence, only note the new activity.
    findings.update_item(
        Key=key,
        UpdateExpression="SET last_seen = :last, updated_at = :now ADD incident_count :one",
        ConditionExpression="attribute_exists(finding_id)",
        ExpressionAttributeValues={":last": evidence["last_seen"], ":now": now, ":one": 1},
    )
    return False


def set_explanation(findings, ip: str, fp: str, explanation: dict) -> None:
    """Only if the finding still shows this fingerprint."""
    try:
        findings.update_item(
            Key={"finding_id": f"honeypot_attacker#{ip}"},
            UpdateExpression="SET explanation = :e",
            ConditionExpression="#evidence.fingerprint = :fp",
            ExpressionAttributeNames={"#evidence": "evidence"},
            ExpressionAttributeValues={":e": explanation, ":fp": fp},
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise


# ---------------------------------------------------------------- run

class Collector:
    def __init__(self, clients: dict, tables: dict, config: dict):
        self.logs = clients["logs"]
        self.bedrock = clients.get("bedrock")
        self.findings = tables["findings"]
        self.counters = tables["counters"]
        self.cache = tables["cache"]
        self.config = config
        self.stats = {"events": 0, "incidents": 0, "suspicious": 0, "ai_calls": 0}
        self.results = {"created_or_updated": 0, "kept_worse": 0, "noise": 0, "truncated_windows": 0,
                        "cache_hits": 0, "ai_skipped": 0}

    def _explain(self, ip: str, evidence: dict, replaced: bool) -> None:
        fp = evidence["fingerprint"]
        if not replaced:
            return
        if self.stats["ai_calls"] >= MAX_AI_CALLS_PER_RUN or self.bedrock is None:
            self.results["ai_skipped"] += 1
            return
        date = _today()
        if not explain.reserve_call(self.counters, date, self.config["daily_limit"]):
            log("warning", "daily AI limit reached, fixed explanation kept")
            self.results["ai_skipped"] += 1
            return
        self.stats["ai_calls"] += 1
        prompt = explain.build_prompt(evidence["commands"], evidence["rule_hits"], evidence["score"])
        try:
            explanation, usage = explain.ask_model(self.bedrock, self.config["model_id"], prompt)
        except ClientError as err:
            log("error", "bedrock call failed", code=err.response["Error"]["Code"])
            return
        input_tokens, output_tokens = int(usage.get("inputTokens", 0)), int(usage.get("outputTokens", 0))
        log("info", "bedrock usage", inputTokens=input_tokens, outputTokens=output_tokens)
        explain.record_usage(self.counters, date, input_tokens, output_tokens)
        if explanation is None:
            log("warning", "model reply was not valid JSON, fixed explanation kept")
            return
        self.cache.put_item(Item={
            "cache_key": cache_key(fp),
            "explanation": explanation,
            "model_id": self.config["model_id"],
            "created_at": iso(int(time.time() * 1000)),
        })
        set_explanation(self.findings, ip, fp, explanation)

    def process_incident(self, ip: str, window_ms: int, events: list[dict]) -> None:
        self.stats["incidents"] += 1
        hits = rule_hits(events)
        points = score(hits)
        if points == 0:
            self.results["noise"] += 1
            return
        fp = fingerprint(trimmed_commands(events), hits)
        evidence = build_evidence(events, hits, points, fp, window_ms)
        fallback = fixed_explanation(hits, points)

        cached = None
        if points >= SUSPICIOUS_SCORE:
            self.stats["suspicious"] += 1
            cached = (self.cache.get_item(Key={"cache_key": cache_key(fp)}).get("Item") or {}).get("explanation")
            if cached:
                self.results["cache_hits"] += 1

        replaced = store_incident(self.findings, ip, evidence, cached or fallback, iso(int(time.time() * 1000)))
        self.results["created_or_updated" if replaced else "kept_worse"] += 1
        if points >= SUSPICIOUS_SCORE and not cached:
            self._explain(ip, evidence, replaced)

    def process_window(self, start_ms: int) -> None:
        raw, truncated = read_window(self.logs, self.config["log_group"], start_ms, start_ms + WINDOW_MS)
        if truncated:
            self.results["truncated_windows"] += 1
            log("warning", "event cap reached in window", window=iso(start_ms), cap=MAX_EVENTS_PER_WINDOW)
        self.stats["events"] += len(raw)
        parsed = [p for p in (parse_event(e) for e in raw) if p is not None]
        for (ip, window_ms), events in group_incidents(parsed).items():
            self.process_incident(ip, window_ms, events)

    def add_stats(self) -> None:
        if not any(self.stats.values()):
            return
        self.counters.update_item(
            Key={"counter_id": f"honeypot_stats#{_today()}"},
            UpdateExpression="ADD events :e, incidents :i, suspicious :s, ai_calls :a",
            ExpressionAttributeValues={
                ":e": self.stats["events"],
                ":i": self.stats["incidents"],
                ":s": self.stats["suspicious"],
                ":a": self.stats["ai_calls"],
            },
        )

    def run(self, now_ms: int, deadline: float) -> dict:
        checkpoint = acquire_lease(self.counters, now_ms)
        if checkpoint is None:
            return {"skipped": "another run is in progress"}
        windows = 0
        try:
            if not checkpoint:
                checkpoint = window_start(now_ms - WINDOW_MS)
            while checkpoint + WINDOW_MS <= now_ms - INGEST_LAG_MS and time.monotonic() < deadline:
                self.process_window(checkpoint)
                checkpoint += WINDOW_MS
                save_checkpoint(self.counters, checkpoint)
                windows += 1
            self.add_stats()
        finally:
            release_lease(self.counters)
        return {
            "windows": windows,
            "processed_until": iso(checkpoint),
            "behind": checkpoint + WINDOW_MS <= now_ms - INGEST_LAG_MS,
            **self.stats,
            "results": self.results,
        }


def _config() -> dict:
    return {
        "log_group": os.environ.get("HONEYPOT_LOG_GROUP", "honeypot-cowrie"),
        "model_id": os.environ["EXPLAIN_MODEL_ID"],
        "daily_limit": _env_int("DAILY_AI_CALLS", DEFAULT_DAILY_AI_CALLS),
    }


def handler(event, context):
    try:
        ddb = boto3.resource("dynamodb")
        collector = Collector(
            clients={"logs": boto3.client("logs"), "bedrock": boto3.client("bedrock-runtime")},
            tables={
                "findings": ddb.Table(os.environ["TABLE_FINDINGS"]),
                "counters": ddb.Table(os.environ["TABLE_COUNTERS"]),
                "cache": ddb.Table(os.environ["TABLE_EXPLANATION_CACHE"]),
            },
            config=_config(),
        )
        budget = TIME_BUDGET_S
        if context is not None and hasattr(context, "get_remaining_time_in_millis"):
            budget = min(budget, context.get_remaining_time_in_millis() / 1000 - 15)
        summary = collector.run(int(time.time() * 1000), time.monotonic() + budget)
    except Exception as err:  # noqa: BLE001 - scheduler retries are off; errors go to logs and back as data
        log("error", "collector failed", error=type(err).__name__)
        return {"error": f"collector failed: {type(err).__name__}"}
    log("info", "collector run", **{k: v for k, v in summary.items() if k != "results"}, results=summary.get("results"))
    return summary
