import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Same layout as Lambda: the function code at the root, the layer in /opt/python.
sys.path.insert(0, str(ROOT / "lambdas" / "shared"))
sys.path.insert(0, str(ROOT / "lambdas" / "scan"))

# Fake credentials so boto3 never touches a real account.
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
