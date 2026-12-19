"""
Build and deploy the Guardian agent stack (infra/agent.yaml). Replaces Wanderbot's deploy.py.

Why not `agentcore deploy`: the toolkit builds a container in CodeBuild, and the lab account
only allows the SMALL build size (Wanderbot patched that). Here the agent runs from a zip on
AgentCore's managed Python 3.12 runtime, so there is no container, ECR or CodeBuild at all.
The runtime is Linux ARM64, so dependencies are installed as Linux ARM64 wheels (installing
them from Windows the normal way gives Windows wheels that fail on the runtime).

Usage (from agent/, with the venv's python):
    python deploy.py build     # build .build/agent.zip only
    python deploy.py deploy    # build, upload, deploy the stack, write INFRA_VALUES.md
    python deploy.py values    # rewrite INFRA_VALUES.md from the stack outputs
    python deploy.py env       # print PowerShell lines to run the agent locally
    python deploy.py dev       # run the agent locally (:8080) with the stack's values
"""

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"
STACK = "cloudsentinel-agent"
DATA_STACK = "cloudsentinel-data"
PYTHON_VERSION = "3.12"
PLATFORM = "aarch64-manylinux2014"
CHECK_INSTANCE_NAME = "guardian-honeypot"

AGENT_DIR = Path(__file__).resolve().parent
REPO = AGENT_DIR.parent
TEMPLATE = REPO / "infra" / "agent.yaml"
BUILD = REPO / ".build"
PKG = BUILD / "agent-pkg"
ZIP = BUILD / "agent.zip"
SOURCES = ["main.py", "guardian"]


def run(cmd: list[str]) -> None:
    print("$", " ".join(cmd))
    subprocess.run(cmd, check=True)


def build() -> Path:
    if PKG.exists():
        shutil.rmtree(PKG)
    PKG.mkdir(parents=True)
    run([
        "uv", "pip", "install",
        "-r", str(AGENT_DIR / "requirements.txt"),
        "--target", str(PKG),
        "--python-platform", PLATFORM,
        "--python-version", PYTHON_VERSION,
        "--only-binary", ":all:",
        "--quiet",
    ])
    for name in SOURCES:
        src = AGENT_DIR / name
        if src.is_dir():
            shutil.copytree(src, PKG / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        else:
            shutil.copy2(src, PKG / name)

    # Deterministic zip: same code -> same hash -> no redeploy
    files = sorted(p for p in PKG.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in files:
            info = zipfile.ZipInfo(path.relative_to(PKG).as_posix(), date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16  # readable on Linux
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, path.read_bytes())
    print(f"built {ZIP} ({ZIP.stat().st_size / 1_000_000:.1f} MB, {len(files)} files)")
    return ZIP


def artifacts_bucket(account: str) -> str:
    name = f"cloudsentinel-artifacts-{account}-{REGION}"
    s3 = boto3.client("s3", region_name=REGION)
    try:
        s3.head_bucket(Bucket=name)
    except ClientError:
        print(f"creating bucket {name}")
        s3.create_bucket(Bucket=name)
        s3.put_public_access_block(
            Bucket=name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            },
        )
    return name


def stack_outputs(stack: str = STACK) -> dict:
    cfn = boto3.client("cloudformation", region_name=REGION)
    outputs = cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in outputs}


def check_instance_id() -> str:
    """Instance for run_server_check: $env:CHECK_INSTANCE_ID, else the running instance tagged Name=CHECK_INSTANCE_NAME."""
    if os.environ.get("CHECK_INSTANCE_ID"):
        return os.environ["CHECK_INSTANCE_ID"]
    ec2 = boto3.client("ec2", region_name=REGION)
    reservations = ec2.describe_instances(Filters=[
        {"Name": "tag:Name", "Values": [CHECK_INSTANCE_NAME]},
        {"Name": "instance-state-name", "Values": ["running", "stopped"]},
    ])["Reservations"]
    ids = [i["InstanceId"] for r in reservations for i in r["Instances"]]
    if len(ids) != 1:
        sys.exit(f"expected 1 instance named {CHECK_INSTANCE_NAME}, found {ids}; set $env:CHECK_INSTANCE_ID")
    print(f"server checks target {ids[0]} ({CHECK_INSTANCE_NAME})")
    return ids[0]


def deploy() -> None:
    instance_id = check_instance_id()
    zip_path = build()
    account = boto3.client("sts", region_name=REGION).get_caller_identity()["Account"]
    bucket = artifacts_bucket(account)
    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()[:16]
    key = f"agent/guardian-agent-{digest}.zip"
    boto3.client("s3", region_name=REGION).upload_file(str(zip_path), bucket, key)
    print(f"uploaded s3://{bucket}/{key}")

    packaged = BUILD / "agent.packaged.yaml"
    run([
        "aws", "cloudformation", "package",
        "--template-file", str(TEMPLATE),
        "--s3-bucket", bucket, "--s3-prefix", "lambdas",
        "--output-template-file", str(packaged),
        "--region", REGION,
    ])
    run([
        "aws", "cloudformation", "deploy",
        "--template-file", str(packaged),
        "--stack-name", STACK,
        "--capabilities", "CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND",
        "--parameter-overrides", f"AgentCodeBucket={bucket}", f"AgentCodeKey={key}", f"DataStackName={DATA_STACK}",
        f"CheckInstanceId={instance_id}",
        "--no-fail-on-empty-changeset",
        "--region", REGION,
    ])
    write_values()


def write_values() -> None:
    agent = stack_outputs(STACK)
    data = stack_outputs(DATA_STACK)
    rows = [("Region", REGION), ("Data stack", DATA_STACK), ("Agent stack", STACK)]
    rows += [(k, v) for k, v in sorted(data.items()) if k.endswith("Name")]
    rows += sorted(agent.items())
    lines = [
        "# Infrastructure values",
        "",
        "Generated by `python agent/deploy.py values` from the CloudFormation outputs.",
        "Do not edit by hand. No secrets belong here.",
        f"Last update: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        "",
        "| Resource | Value |",
        "| --- | --- |",
        *[f"| {k} | `{v}` |" for k, v in rows],
        "",
        "## Useful commands",
        "",
        "```powershell",
        "cd agent",
        ".venv\\Scripts\\python.exe chat.py            # chat with the deployed agent",
        ".venv\\Scripts\\python.exe deploy.py deploy   # redeploy after a change",
        f"aws logs tail {agent.get('AgentLogGroup', '<log group>')} --follow --region {REGION}",
        "```",
        "",
    ]
    out = AGENT_DIR / "INFRA_VALUES.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out}")


def local_env() -> dict:
    agent = stack_outputs(STACK)
    data = stack_outputs(DATA_STACK)
    return {
        "AWS_REGION": REGION,
        "CHAT_MODEL_ID": agent["ChatModelId"],
        "DEEP_MODEL_ID": agent["DeepModelId"],
        "MEMORY_ID": agent["MemoryId"],
        "GATEWAY_URL": agent["GatewayUrl"],
        "TABLE_COUNTERS": data["CountersTableName"],
    }


def print_env() -> None:
    for k, v in local_env().items():
        print(f'$env:{k}="{v}"')


def dev() -> None:
    import os

    print("Guardian agent on http://localhost:8080 (the dashboard reaches it via /api/agent). Ctrl+C to stop.")
    subprocess.run([sys.executable, "main.py"], cwd=AGENT_DIR, env={**os.environ, **local_env(), "PYTHONIOENCODING": "utf-8"}, check=True)  # utf-8: emoji in Windows logs


COMMANDS = {"build": build, "deploy": deploy, "values": write_values, "env": print_env, "dev": dev}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        sys.exit(1)
    COMMANDS[sys.argv[1]]()
