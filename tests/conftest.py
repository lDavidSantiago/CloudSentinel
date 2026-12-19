import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Same import path the shared Lambda Layer gives at runtime (/opt/python).
sys.path.insert(0, str(ROOT / "lambdas" / "shared"))

# Never touch a real account from tests.
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ.pop("AWS_PROFILE", None)


def load_handler(lambda_name):
    """Load lambdas/<name>/handler.py under a unique module name.

    Every Lambda has a handler.py, so a plain `import handler` would collide.
    """
    path = ROOT / "lambdas" / lambda_name / "handler.py"
    module_name = f"{lambda_name}_handler"
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def handler_loader():
    return load_handler
