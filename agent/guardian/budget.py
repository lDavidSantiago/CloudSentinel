"""Daily AI-call budget, shared with the rest of Guardian through Counters (ai_calls#<date>)."""

from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from guardian.config import DAILY_AI_CALLS, REGION, TABLE_COUNTERS
from guardian.logging_setup import logger
from guardian.models import Usage


class Budget:
    def __init__(
        self, table_name: str = TABLE_COUNTERS, daily_limit: int = DAILY_AI_CALLS
    ):
        self.daily_limit = daily_limit
        self.table = (
            boto3.resource("dynamodb", region_name=REGION).Table(table_name)
            if table_name
            else None
        )

    @staticmethod
    def _key() -> dict:
        return {"counter_id": f"ai_calls#{datetime.now(timezone.utc):%Y-%m-%d}"}

    def try_consume(self) -> bool:
        """Atomically count one AI call. False when today's limit is reached."""
        if self.table is None:
            logger.warning("budget: TABLE_COUNTERS not set, limit not enforced")
            return True
        try:
            self.table.update_item(
                Key=self._key(),
                UpdateExpression="ADD #c :one",
                ConditionExpression="attribute_not_exists(#c) OR #c < :limit",
                ExpressionAttributeNames={"#c": "count"},
                ExpressionAttributeValues={":one": 1, ":limit": self.daily_limit},
            )
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                logger.warning(
                    "budget: daily limit of %d AI calls reached", self.daily_limit
                )
                return False
            raise

    def record(self, usage: Usage, label: str) -> None:
        logger.info(
            "usage [%s]: input=%d output=%d tokens",
            label,
            usage.input_tokens,
            usage.output_tokens,
        )
        if self.table is None:
            return
        try:
            self.table.update_item(
                Key=self._key(),
                UpdateExpression="ADD input_tokens :i, output_tokens :o",
                ExpressionAttributeValues={
                    ":i": usage.input_tokens,
                    ":o": usage.output_tokens,
                },
            )
        except ClientError as exc:
            logger.error("budget: could not record usage: %s", exc)
