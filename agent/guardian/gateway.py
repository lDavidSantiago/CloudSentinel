"""AgentCore Gateway (MCP) client with AWS IAM (SigV4) auth.

The Gateway uses AuthorizerType AWS_IAM, so it is not open to the internet:
every MCP request is signed with the runtime role's credentials.
"""

import boto3
import httpx2
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from mcp.client.streamable_http import streamable_http_client
from strands.tools.mcp.mcp_agent_tool import MCPAgentTool
from strands.tools.mcp.mcp_client import MCPClient

from guardian.config import REGION

SERVICE = "bedrock-agentcore"


class AwsSigV4Auth(httpx2.Auth):
    """Signs each HTTP request with SigV4 (fresh credentials every time, so role rotation works)."""

    requires_request_body = True

    def __init__(self, region: str = REGION, service: str = SERVICE, session: boto3.Session | None = None):
        self.region = region
        self.service = service
        self.session = session or boto3.Session()

    def auth_flow(self, request):
        credentials = self.session.get_credentials().get_frozen_credentials()
        signed_headers = {"host": request.url.netloc.decode() if isinstance(request.url.netloc, bytes) else request.url.netloc}
        if "content-type" in request.headers:
            signed_headers["content-type"] = request.headers["content-type"]
        aws_request = AWSRequest(method=request.method, url=str(request.url), data=request.content, headers=signed_headers)
        SigV4Auth(credentials, self.service, self.region).add_auth(aws_request)
        for key, value in aws_request.headers.items():
            request.headers[key] = value
        yield request


def make_gateway_client(url: str) -> MCPClient:
    def transport():
        http_client = httpx2.AsyncClient(auth=AwsSigV4Auth(), timeout=httpx2.Timeout(60.0, read=300.0))
        return streamable_http_client(url, http_client=http_client)

    return MCPClient(transport)  # pyright: ignore[reportArgumentType]


def gateway_tools(client: MCPClient, include: set[str] | None = None) -> list[MCPAgentTool]:
    """List the Gateway tools with the "<target>___" prefix removed (short names work better).

    Calls still go to the Gateway with the full name. `include` filters by short name.
    """
    tools = []
    for t in client.list_tools_sync():
        short = t.tool_name.split("___", 1)[-1]
        if include is None or short in include:
            tools.append(MCPAgentTool(t.mcp_tool, client, name_override=short))
    return tools
