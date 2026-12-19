import logging
import os
import sys

from guardian.config import LOG_LEVEL

# (message prefix, emoji, ANSI color). First match wins; tool lines start with "[chat] " / "[deep] ".
STYLES = [
    ("message (", "💬", "1;36"),  # bold cyan: a new chat message
    ("=", "", "2"),  # dim separator
    ("memory:", "🧠", "35"),  # magenta
    ("usage", "💰", "34"),  # blue
    ("budget", "💰", "34"),
    ("deep_investigate", "🔬", "1;35"),
    ("step limit", "🛑", "31"),
    ("-> ", "🔧", "33"),  # yellow: tool called
    ("ok ", "✅", "32"),  # green: tool answered
    ("x ", "❌", "31"),  # red: tool failed
    ("!! ", "⚠️ ", "33"),  # tool returned an error status
]
LEVELS = {logging.WARNING: ("⚠️ ", "33"), logging.ERROR: ("❌", "1;31"), logging.CRITICAL: ("❌", "1;31")}


def _style(record: logging.LogRecord) -> tuple[str, str]:
    if record.levelno >= logging.WARNING:
        return LEVELS.get(record.levelno, LEVELS[logging.ERROR])
    text = record.getMessage()
    if text.startswith("["):  # tool lines: "[chat] -> name ..."
        text = text.split("] ", 1)[-1]
    for prefix, emoji, color in STYLES:
        if text.startswith(prefix):
            return emoji, color
    return "", ""


class PrettyFormatter(logging.Formatter):
    """Emoji everywhere; color only in a real terminal (CloudWatch gets plain text)."""

    def __init__(self, color: bool):
        super().__init__("%(asctime)s  %(message)s", datefmt="%H:%M:%S")
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        emoji, color = _style(record)
        line = super().format(record)
        if emoji:
            time, _, rest = line.partition("  ")
            line = f"{time}  {emoji} {rest}"
        return f"\033[{color}m{line}\033[0m" if self.color and color else line


_color = sys.stderr.isatty() and "NO_COLOR" not in os.environ
_handler = logging.StreamHandler()
_handler.setFormatter(PrettyFormatter(_color))
logging.basicConfig(level=logging.INFO, handlers=[_handler])

# Quiet third-party INFO noise; their warnings and errors still show.
for noisy in ("botocore", "urllib3", "httpx", "httpx2", "mcp", "bedrock_agentcore", "uvicorn.access", "strands"):
    logging.getLogger(noisy).setLevel(logging.WARNING)

logger = logging.getLogger("Guardian")
logger.setLevel(LOG_LEVEL)
tool_logger = logging.getLogger("Guardian.Tools")
tool_logger.setLevel(LOG_LEVEL)
