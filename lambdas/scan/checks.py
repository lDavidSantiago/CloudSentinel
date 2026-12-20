"""Scanner checks. Each check only reads (describe_*/list_*/get_*) and returns findings.

Pure helpers (no boto3) build each finding from AWS data, so they can be tested without AWS.
Every check skips resources tagged guardian:role = honeypot (security.md).
"""

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from guardian_shared.findings import make_finding
from guardian_shared.prices import ebs_monthly, ec2_monthly, public_ipv4_monthly

SSH_PORT = 22
RDP_PORT = 3389
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
HONEYPOT_TAG = ("guardian:role", "honeypot")
MAX_EVIDENCE_RULES = 5

IDLE_CPU_PERCENT = 5.0
IDLE_WINDOW = timedelta(hours=24)
DEFAULT_KEY_AGE_DAYS = 90

PUBLIC_ACL_GRANTEES = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
_BPA_FIELDS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


# ---------------------------------------------------------------- helpers

def is_honeypot(tags: list | None) -> bool:
    """True if the resource has the tag guardian:role = honeypot."""
    key, value = HONEYPOT_TAG
    return any(t.get("Key") == key and t.get("Value") == value for t in tags or [])


def name_tag(tags: list | None) -> str | None:
    return next((t.get("Value") for t in tags or [] if t.get("Key") == "Name"), None)


def _error_code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


# ---------------------------------------------------------------- security groups

def _covers_port(permission: dict, port: int) -> bool:
    protocol = str(permission.get("IpProtocol", ""))
    if protocol == "-1":  # all traffic, all ports
        return True
    if protocol not in ("tcp", "6"):
        return False
    from_port = permission.get("FromPort")
    to_port = permission.get("ToPort")
    if from_port is None or to_port is None:
        return False
    return from_port <= port <= to_port


def open_to_internet(permissions: list, port: int) -> list[dict]:
    """Inbound rules that expose `port` to 0.0.0.0/0 or ::/0. Prefix lists are ignored."""
    exposures = []
    for perm in permissions or []:
        if not _covers_port(perm, port):
            continue
        cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
        cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
        for cidr in cidrs:
            if cidr in OPEN_CIDRS:
                exposures.append(
                    {
                        "protocol": str(perm.get("IpProtocol")),
                        "from_port": perm.get("FromPort"),
                        "to_port": perm.get("ToPort"),
                        "cidr": cidr,
                    }
                )
    return exposures


def sg_open_port_finding(group: dict, port: int, finding_type: str) -> dict | None:
    """Finding for one security group, or None if `port` is not open or it is the honeypot."""
    if is_honeypot(group.get("Tags")):
        return None
    exposures = open_to_internet(group.get("IpPermissions", []), port)
    if not exposures:
        return None
    return make_finding(
        finding_type=finding_type,
        resource=group["GroupId"],
        resource_name=group.get("GroupName"),
        severity="high",
        action="fix",
        evidence={"port": port, "cidr": exposures[0]["cidr"], "rules": exposures[:MAX_EVIDENCE_RULES]},
    )


def sg_open_ssh_finding(group: dict) -> dict | None:
    return sg_open_port_finding(group, SSH_PORT, "sg_open_ssh")


def sg_open_rdp_finding(group: dict) -> dict | None:
    return sg_open_port_finding(group, RDP_PORT, "sg_open_rdp")


def _security_groups(clients: dict):
    for page in clients["ec2"].get_paginator("describe_security_groups").paginate():
        yield from page.get("SecurityGroups", [])


def check_sg_open_ssh(clients: dict) -> list[dict]:
    """Security groups with SSH (22) open to the whole internet (IPv4 or IPv6)."""
    return [f for g in _security_groups(clients) if (f := sg_open_ssh_finding(g))]


def check_sg_open_rdp(clients: dict) -> list[dict]:
    """Security groups with Remote Desktop (3389) open to the whole internet."""
    return [f for g in _security_groups(clients) if (f := sg_open_rdp_finding(g))]


# ---------------------------------------------------------------- S3

def bpa_fully_on(config: dict | None) -> bool:
    """Block Public Access stops every kind of public access only if all four switches are on."""
    return bool(config) and all(config.get(field) for field in _BPA_FIELDS)


def acl_is_public(grants: list | None) -> bool:
    return any((g.get("Grantee") or {}).get("URI") in PUBLIC_ACL_GRANTEES for g in grants or [])


def s3_public_finding(bucket: str, policy_public: bool, acl_public: bool, bucket_bpa: dict | None) -> dict | None:
    """Public through its policy or ACL, and Block Public Access does not stop it."""
    if bpa_fully_on(bucket_bpa) or not (policy_public or acl_public):
        return None
    return make_finding(
        finding_type="s3_public",
        resource=bucket,
        resource_name=bucket,
        severity="critical",
        action="fix",
        evidence={"policy_public": policy_public, "acl_public": acl_public},
    )


def _bucket_bpa(s3, bucket: str) -> dict | None:
    try:
        return s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if _error_code(err) == "NoSuchPublicAccessBlockConfiguration":
            return None
        raise


def _bucket_policy_public(s3, bucket: str) -> bool:
    try:
        return bool(s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"].get("IsPublic"))
    except ClientError as err:
        if _error_code(err) in ("NoSuchBucketPolicy", "NoSuchBucket"):
            return False
        raise


def _bucket_tags(s3, bucket: str) -> list:
    try:
        return s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except ClientError as err:
        if _error_code(err) == "NoSuchTagSet":
            return []
        raise


def _account_bpa(clients: dict) -> dict | None:
    try:
        return clients["s3control"].get_public_access_block(AccountId=clients["account_id"])[
            "PublicAccessBlockConfiguration"
        ]
    except ClientError as err:
        if _error_code(err) == "NoSuchPublicAccessBlockConfiguration":
            return None
        raise


def check_s3_public(clients: dict) -> list[dict]:
    """Buckets anyone on the internet can read. If the account-level Block Public Access is fully on,
    no bucket can be public, so nothing else is read."""
    if bpa_fully_on(_account_bpa(clients)):
        return []
    s3 = clients["s3"]
    findings = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        if is_honeypot(_bucket_tags(s3, name)):
            continue
        finding = s3_public_finding(
            name,
            _bucket_policy_public(s3, name),
            acl_is_public(s3.get_bucket_acl(Bucket=name).get("Grants")),
            _bucket_bpa(s3, name),
        )
        if finding:
            findings.append(finding)
    return findings


# ---------------------------------------------------------------- IAM

def root_no_mfa_finding(summary_map: dict, account_id: str) -> dict | None:
    if summary_map.get("AccountMFAEnabled", 0):
        return None
    return make_finding(
        finding_type="root_no_mfa",
        resource=account_id,
        resource_name="root user",
        severity="critical",
        action="manual",
        evidence={"account_mfa_enabled": False},
    )


def check_root_no_mfa(clients: dict) -> list[dict]:
    summary = clients["iam"].get_account_summary().get("SummaryMap", {})
    finding = root_no_mfa_finding(summary, clients["account_id"])
    return [finding] if finding else []


def old_access_key_finding(key: dict, now: datetime, max_age_days: int) -> dict | None:
    """Active key older than max_age_days. Inactive keys are not a risk (they do not work)."""
    if key.get("Status") != "Active":
        return None
    age_days = (now - key["CreateDate"]).days
    if age_days < max_age_days:
        return None
    return make_finding(
        finding_type="old_access_key",
        resource=key["AccessKeyId"],
        resource_name=key.get("UserName"),
        severity="high",
        action="fix",
        evidence={"user": key.get("UserName"), "age_days": age_days, "max_age_days": max_age_days},
    )


def check_old_access_key(clients: dict) -> list[dict]:
    iam = clients["iam"]
    now = clients.get("now") or datetime.now(timezone.utc)
    max_age = clients.get("key_age_days", DEFAULT_KEY_AGE_DAYS)
    findings = []
    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            for key_page in iam.get_paginator("list_access_keys").paginate(UserName=user["UserName"]):
                for key in key_page.get("AccessKeyMetadata", []):
                    finding = old_access_key_finding(key, now, max_age)
                    if finding:
                        findings.append(finding)
    return findings


# ---------------------------------------------------------------- EC2 cost

def ec2_idle_finding(instance: dict, avg_cpu: float | None, now: datetime) -> dict | None:
    """Running for at least 24 h with average CPU under 5%. No data = we cannot tell, no finding."""
    if instance.get("State", {}).get("Name") != "running" or is_honeypot(instance.get("Tags")):
        return None
    if avg_cpu is None or avg_cpu >= IDLE_CPU_PERCENT:
        return None
    if now - instance["LaunchTime"] < IDLE_WINDOW:
        return None
    instance_type = instance.get("InstanceType", "")
    monthly = ec2_monthly(instance_type)
    return make_finding(
        finding_type="ec2_idle",
        resource=instance["InstanceId"],
        resource_name=name_tag(instance.get("Tags")),
        severity="cost",
        action="fix",
        monthly_cost=monthly,
        evidence={
            "instance_type": instance_type,
            "avg_cpu_24h": round(avg_cpu, 2),
            "price_known": monthly is not None,
        },
    )


def _average_cpu(cloudwatch, instance_ids: list[str], now: datetime) -> dict:
    """Average CPUUtilization over the last 24 h per instance, in batches of 500 (GetMetricData limit)."""
    averages = {}
    for start in range(0, len(instance_ids), 500):
        batch = instance_ids[start : start + 500]
        queries = [
            {
                "Id": f"i{n}",
                "Label": instance_id,
                "MetricStat": {
                    "Metric": {
                        "Namespace": "AWS/EC2",
                        "MetricName": "CPUUtilization",
                        "Dimensions": [{"Name": "InstanceId", "Value": instance_id}],
                    },
                    "Period": 3600,
                    "Stat": "Average",
                },
            }
            for n, instance_id in enumerate(batch)
        ]
        kwargs = {"MetricDataQueries": queries, "StartTime": now - IDLE_WINDOW, "EndTime": now}
        while True:
            resp = cloudwatch.get_metric_data(**kwargs)
            for result in resp.get("MetricDataResults", []):
                values = result.get("Values") or []
                if values:
                    averages[result["Label"]] = sum(values) / len(values)
            if not resp.get("NextToken"):
                break
            kwargs["NextToken"] = resp["NextToken"]
    return averages


def check_ec2_idle(clients: dict) -> list[dict]:
    now = clients.get("now") or datetime.now(timezone.utc)
    instances = []
    filters = [{"Name": "instance-state-name", "Values": ["running"]}]
    for page in clients["ec2"].get_paginator("describe_instances").paginate(Filters=filters):
        for reservation in page.get("Reservations", []):
            instances.extend(i for i in reservation.get("Instances", []) if not is_honeypot(i.get("Tags")))
    if not instances:
        return []
    cpu = _average_cpu(clients["cloudwatch"], [i["InstanceId"] for i in instances], now)
    return [f for i in instances if (f := ec2_idle_finding(i, cpu.get(i["InstanceId"]), now))]


# ---------------------------------------------------------------- EBS / Elastic IP cost

def ebs_unattached_finding(volume: dict) -> dict | None:
    if volume.get("State") != "available" or is_honeypot(volume.get("Tags")):
        return None
    monthly = ebs_monthly(volume.get("VolumeType", ""), volume.get("Size"))
    return make_finding(
        finding_type="ebs_unattached",
        resource=volume["VolumeId"],
        resource_name=name_tag(volume.get("Tags")),
        severity="cost",
        action="manual",
        monthly_cost=monthly,
        evidence={
            "size_gb": volume.get("Size"),
            "volume_type": volume.get("VolumeType"),
            "price_known": monthly is not None,
        },
    )


def check_ebs_unattached(clients: dict) -> list[dict]:
    filters = [{"Name": "status", "Values": ["available"]}]
    findings = []
    for page in clients["ec2"].get_paginator("describe_volumes").paginate(Filters=filters):
        findings.extend(f for v in page.get("Volumes", []) if (f := ebs_unattached_finding(v)))
    return findings


def eip_unused_finding(address: dict) -> dict | None:
    if address.get("AssociationId") or address.get("InstanceId") or is_honeypot(address.get("Tags")):
        return None
    return make_finding(
        finding_type="eip_unused",
        resource=address.get("AllocationId") or address["PublicIp"],
        resource_name=address.get("PublicIp"),
        severity="cost",
        action="manual",
        monthly_cost=public_ipv4_monthly(),
        evidence={"public_ip": address.get("PublicIp")},
    )


def check_eip_unused(clients: dict) -> list[dict]:
    return [f for a in clients["ec2"].describe_addresses().get("Addresses", []) if (f := eip_unused_finding(a))]


# ---------------------------------------------------------------- registry

# (finding type, check). The handler runs them in this order; a failing check does not stop the others.
CHECKS = [
    ("sg_open_ssh", check_sg_open_ssh),
    ("sg_open_rdp", check_sg_open_rdp),
    ("s3_public", check_s3_public),
    ("root_no_mfa", check_root_no_mfa),
    ("old_access_key", check_old_access_key),
    ("ec2_idle", check_ec2_idle),
    ("ebs_unattached", check_ebs_unattached),
    ("eip_unused", check_eip_unused),
]
