"""
Terminal chat with Guardian, streaming the reply as it is written.

    python chat.py           -> agent deployed on AgentCore (ARN from the cloudsentinel-agent stack)
    python chat.py --dev     -> local server (start it first: python main.py)

Options:
    --session ID     reuse a session to continue an earlier conversation
    --port N         local server port for --dev (default: 8080)

Type 'exit' to quit, 'new' for a fresh session.
"""

import argparse
import json
import sys
import urllib.request
import uuid

import boto3

REGION = "us-east-1"
STACK = "cloudsentinel-agent"


def new_session_id() -> str:
    return f"chat-{uuid.uuid4()}"  # AgentCore requires >= 33 chars


def runtime_arn() -> str:
    cfn = boto3.client("cloudformation", region_name=REGION)
    outputs = cfn.describe_stacks(StackName=STACK)["Stacks"][0]["Outputs"]
    return next(o["OutputValue"] for o in outputs if o["OutputKey"] == "AgentRuntimeArn")


def print_stream(lines) -> None:
    """Print Server-Sent Events ("data: <json string>") as they arrive; plain JSON otherwise."""
    for raw in lines:
        line = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        line = line.strip()
        if not line:
            continue
        if line.startswith("data:"):
            chunk = json.loads(line[5:].strip())
            if isinstance(chunk, str):
                print(chunk, end="", flush=True)
            elif isinstance(chunk, dict) and chunk.get("type") == "error":
                detail = f" ({chunk['detail']})" if chunk.get("detail") else ""
                print(f"\n[error] {chunk.get('message')}{detail}\n", end="", flush=True)
            elif isinstance(chunk, dict) and chunk.get("type") == "tool_start":
                print(f"\n[tool: {chunk.get('name')}]\n", end="", flush=True)  # other UI events are for the dashboard
        else:
            print(line, end="", flush=True)
    print("\n")


def ask_cloud(client, arn: str, session_id: str, message: str) -> None:
    resp = client.invoke_agent_runtime(
        agentRuntimeArn=arn,
        runtimeSessionId=session_id,
        payload=json.dumps({"message": message}).encode("utf-8"),
    )
    print_stream(resp["response"].iter_lines())


def ask_local(port: int, session_id: str, message: str) -> None:
    req = urllib.request.Request(
        f"http://localhost:{port}/invocations",
        data=json.dumps({"message": message}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": session_id,
        },
    )
    with urllib.request.urlopen(req, timeout=300) as r:
        print_stream(r)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--dev", action="store_true", help="talk to the local server")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--session", default=None)
    args = p.parse_args()

    sys.stdout.reconfigure(encoding="utf-8")
    session_id = args.session or new_session_id()

    if args.dev:
        target = f"LOCAL (localhost:{args.port})"
        ask = lambda msg: ask_local(args.port, session_id, msg)
    else:
        arn = runtime_arn()
        client = boto3.client("bedrock-agentcore", region_name=REGION)
        target = f"AWS ({arn.split('/')[-1]})"
        ask = lambda msg: ask_cloud(client, arn, session_id, msg)

    print(f"Guardian chat -> {target}")
    print(f"session={session_id}")
    print("Type 'exit' to quit, 'new' for a fresh session.\n")

    while True:
        try:
            msg = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not msg:
            continue
        if msg.lower() in ("exit", "quit"):
            break
        if msg.lower() == "new":
            session_id = new_session_id()
            print(f"(new session: {session_id})\n")
            continue
        print("\nGuardian: ", end="", flush=True)
        try:
            ask(msg)
        except Exception as e:
            print(f"\n[error] {type(e).__name__}: {e}\n")

    print(f"Bye! Resume later with: python chat.py{' --dev' if args.dev else ''} --session {session_id}")


if __name__ == "__main__":
    main()
