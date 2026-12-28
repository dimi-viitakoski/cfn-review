"""Do the packages in the image have known security problems? Asks osv.dev, so it needs a network.

    python3 tools/vulnerabilities.py

For development only, on a computer with Docker. Sends only names and versions of packages.
"""

import json
import re
import subprocess
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent.parent
SERVICE = "https://api.osv.dev/v1/querybatch"


def main() -> None:
    packages = []
    for name in ("run", "test"):
        text = (ROOT / "requirements" / f"{name}.txt").read_text()
        packages += [("PyPI", *found) for found in re.findall(r"^([\w.-]+)==([\w.]+)", text, re.M)]
    system = "Alpine:v" + ".".join(_inside("cat /etc/alpine-release").split(".")[:2])
    for line in _inside("apk info -v 2>/dev/null").split():
        if found := re.fullmatch(r"(.+)-(\d[^-]*-r\d+)", line):
            packages.append((system, found[1], found[2]))
    questions = [
        {"package": {"ecosystem": kind, "name": name}, "version": version}
        for kind, name, version in packages
    ]
    request = urllib.request.Request(
        SERVICE,
        json.dumps({"queries": questions}).encode(),
        {"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as answer:
        results = json.load(answer)["results"]
    for (kind, name, version), result in zip(packages, results, strict=True):
        if known := [problem["id"] for problem in result.get("vulns", [])]:
            print(f"{kind} {name} {version}: {', '.join(known)}")
    print(f"{len(packages)} packages checked")


def _inside(command: str) -> str:
    run = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", "cfn-review-test"]
    return subprocess.run([*run, "-c", command], capture_output=True, text=True, check=True).stdout


if __name__ == "__main__":
    main()
