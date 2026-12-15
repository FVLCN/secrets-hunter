import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
scan = report["scan"]
if scan["status"] != "complete" or scan["skips"]:
    sys.exit("Check scan.status, scan.failures and scan.skips before using this report.")

counts = report["reporting"]
print(f"{counts['reported_findings']} of {counts['detected_findings']} findings in the report")

for finding in report["findings"]:
    decision = finding["decision"]
    if decision["disposition"] == "reject":
        continue
    loc = finding["location"]
    print(f"{loc['path']}:{loc['line']}  {decision['disposition']}  {decision['confidence']}%")
