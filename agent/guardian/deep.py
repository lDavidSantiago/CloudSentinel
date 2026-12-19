"""deep_investigate: the chat agent (Haiku) hands one hard question to a Sonnet sub-agent.

The sub-agent only gets read-only tools, so it can never propose or change anything.
"""

from pydantic import ValidationError
from strands import Agent, tool
from strands.models import BedrockModel

from guardian.budget import Budget
from guardian.config import DEEP_MODEL_ID, MAX_STEPS, MAX_TOKENS, REGION
from guardian.hooks import StepLimitHookProvider, ToolLoggingHookProvider
from guardian.logging_setup import logger
from guardian.models import DeepInvestigateInput, Usage
from guardian.prompts import DEEP_SYSTEM_PROMPT

READ_ONLY_TOOLS = {"list_findings", "get_finding", "run_server_check", "get_instance", "check_cves"}


def make_deep_investigate(read_only_tools: list, budget: Budget):
    deep_model = BedrockModel(model_id=DEEP_MODEL_ID, region_name=REGION, max_tokens=MAX_TOKENS)

    @tool
    def deep_investigate(finding_id: str, question: str) -> str:
        """Run a slower, more thorough investigation of one finding with a stronger model.

        Use it only when the stored explanation is not enough: impact analysis, attack paths,
        or deciding what to fix first. At most once per user question.

        Args:
            finding_id: The finding to investigate, exactly as returned by list_findings (<type>#<resource>).
            question: What to find out, in one or two sentences.
        """
        try:
            args = DeepInvestigateInput(finding_id=finding_id, question=question)
        except ValidationError as exc:
            return f"Invalid input: {exc.errors()[0]['msg']}"
        if not budget.try_consume():
            return "Daily AI limit reached. Answer with the stored explanation instead."

        logger.info("deep_investigate: %s (%s)", args.finding_id, DEEP_MODEL_ID)
        investigator = Agent(
            model=deep_model,
            system_prompt=DEEP_SYSTEM_PROMPT,
            tools=read_only_tools,
            hooks=[StepLimitHookProvider(MAX_STEPS), ToolLoggingHookProvider(label="deep")],
            callback_handler=None,
        )
        try:
            result = investigator(f"Finding: {args.finding_id}\nQuestion: {args.question}")
        except Exception as exc:
            logger.exception("deep_investigate failed")
            return f"Deep investigation failed: {type(exc).__name__}"
        budget.record(Usage.from_result(result), "deep")
        return str(result).strip()

    return deep_investigate
