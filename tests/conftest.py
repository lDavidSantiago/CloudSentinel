import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The layer, as in Lambda's /opt/python. Lambda code is loaded by file path in each test
# (several Lambdas have a module called handler.py, so they must not share sys.path).
sys.path.insert(0, str(ROOT / "lambdas" / "shared"))

# Fake credentials so boto3 never touches a real account.
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
