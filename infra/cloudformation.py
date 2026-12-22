"""Generate the CloudFormation alternative from the same Lambda source as Terraform."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def template():
    engine = (ROOT / "src/engine.py").read_text(encoding="utf-8")
    handler = (ROOT / "src/handler.py").read_text(encoding="utf-8")
    shared = "from engine import WINDOW, assess, detect"
    if handler.count(shared) != 1:
        raise ValueError("Check engine imports before packaging")
    stack = json.loads((ROOT / "infra/stack.json").read_text(encoding="utf-8"))
    resources = stack["Resources"]
    source = engine + "\n" + handler.replace(shared, "")
    compile(source, "index.py", "exec")
    resources["Detector"]["Properties"]["Code"]["ZipFile"] = source
    events = json.loads((ROOT / "infra/events.json").read_text(encoding="utf-8"))
    pattern = resources["EventRule"]["Properties"]["EventPattern"]
    pattern["detail"]["eventName"] = events
    return stack


if __name__ == "__main__":
    print(json.dumps(template(), indent=2))
