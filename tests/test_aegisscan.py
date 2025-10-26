import subprocess
import json
from pathlib import Path
import sys

THIS = Path(__file__).parent.parent
SCRIPT = THIS / "aegisscan.py"
EXAMPLE = THIS / "example_contracts" / "Vault.sol"

def run_scan():
    proc = subprocess.run([sys.executable, str(SCRIPT), str(EXAMPLE), "--json", "out.json"], capture_output=True, text=True)
    # script prints scan; ensure JSON was written
    outp = Path("out.json").read_text()
    data = json.loads(outp)
    assert "findings" in data
    assert len(data["findings"]) >= 1

if __name__ == "__main__":
    run_scan()
    print("AegisScan test passed")
