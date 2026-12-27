#!/usr/bin/env python3
"""Exercise package download errors from the deployed ARM script."""
import json
import os
from pathlib import Path
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = Path(__file__).resolve().parents[1]
BASE = "39a886b5932be5b06bbaaf90b8b3267cf7c490b5"
template = json.loads((REPO / "azuredeploy.json").read_text())
resource = next(r for r in template["resources"]
                if "triggerFirstRun" in r.get("name", ""))
script = resource["properties"]["scriptContent"]
base_template = json.loads(subprocess.check_output(
    ["git", "show", f"{BASE}:azuredeploy.json"], cwd=REPO, text=True))
base_resource = next(r for r in base_template["resources"]
                     if "triggerFirstRun" in r.get("name", ""))
base_script = base_resource["properties"]["scriptContent"]


def segment(source, pattern):
    match = re.search(pattern, source)
    if not match:
        raise SystemExit("FAIL: package command not found in deployment script")
    return match.group(0)


PREFLIGHT_PATTERN = (
    r'code=\$\(curl -sS -o /dev/null -w .*?\); '
    r'\[ "\$code" = 200 \] \|\| \{.*?exit 1; \}'
)
BASELINE_PATTERN = (
    r'code=\$\(curl -s -o /dev/null -w .*?\); '
    r'\[ "\$code" = 200 \] \|\| \{.*?exit 1; \}'
)
DOWNLOAD_PATTERN = (
    r'curl -sSL -o /tmp/package\.zip "\$PACKAGE_URL"; '
    r'python3 -c .*?; echo "package downloaded: .*?"'
)
preflight = segment(script, PREFLIGHT_PATTERN)
baseline_preflight = segment(base_script, BASELINE_PATTERN)
download = segment(script, DOWNLOAD_PATTERN)
baseline_download = segment(base_script, DOWNLOAD_PATTERN)


class NotFound(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"not a zip")

    def log_message(self, *_args):
        pass


def run(command, url, path=None):
    if path:
        command = command.replace("/tmp/package.zip", path)
    env = os.environ.copy()
    for key in list(env):
        if key.lower().endswith("_proxy"):
            env.pop(key)
    env.update(PACKAGE_URL=url, NO_PROXY="*", no_proxy="*")
    return subprocess.run(["bash", "-c", "set -e\n" + command], env=env,
                          capture_output=True, text=True, timeout=12)


def check(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


server = ThreadingHTTPServer(("127.0.0.1", 0), NotFound)
threading.Thread(target=server.serve_forever, daemon=True).start()
urls = {
    "DNS": "http://taxii-package-does-not-resolve.invalid/package.zip",
    "closed-port": "http://127.0.0.1:1/package.zip",
    "HTTP-404": f"http://127.0.0.1:{server.server_port}/package.zip",
}

try:
    check(preflight.replace("curl -sS -o", "curl -s -o", 1) == baseline_preflight,
          "the in-memory reverted command differs from base commit")
    for name in urls:
        old = run(baseline_preflight, urls[name])
        if name == "DNS":
            check(old.returncode == 6 and not old.stderr,
                  f"baseline DNS: rc={old.returncode}, stderr={old.stderr!r}")
        elif name == "closed-port":
            check(old.returncode == 7 and not old.stderr,
                  f"baseline port: rc={old.returncode}, stderr={old.stderr!r}")
        else:
            check(old.returncode != 0 and "HTTP 404" in old.stderr,
                  f"baseline HTTP: rc={old.returncode}, stderr={old.stderr!r}")
        print(f"preflight before {name}: rc={old.returncode}; stdout={old.stdout.strip()!r}; stderr={old.stderr.strip()!r}")

    for name, url in urls.items():
        result = run(preflight, url)
        if name == "DNS":
            check(result.returncode == 6 and "Could not resolve host" in result.stderr,
                  f"preflight DNS: rc={result.returncode}, stderr={result.stderr!r}")
        elif name == "closed-port":
            check(result.returncode == 7 and "Failed to connect" in result.stderr,
                  f"preflight port: rc={result.returncode}, stderr={result.stderr!r}")
        else:
            check(result.returncode != 0 and "HTTP 404" in result.stderr,
                  f"preflight HTTP: rc={result.returncode}, stderr={result.stderr!r}")
        print(f"preflight after {name}: rc={result.returncode}; stdout={result.stdout.strip()!r}; stderr={result.stderr.strip()!r}")

    for stage, command in (("before", baseline_download), ("after", download)):
        for name, url in urls.items():
            path = f"/tmp/taxii-package-error-test-{os.getpid()}-{stage}.zip"
            result = run(command, url, path)
            expected = {"DNS": "Could not resolve host", "closed-port": "Failed to connect",
                        "HTTP-404": "not a readable zip"}[name]
            check(result.returncode != 0 and expected in result.stderr,
                  f"download {stage} {name}: rc={result.returncode}, stderr={result.stderr!r}")
            print(f"download {stage} {name}: rc={result.returncode}; stdout={result.stdout.strip()!r}; stderr={result.stderr.strip()!r}")

    mutant = preflight.replace("curl -sS -o", "curl -s -o", 1)
    failures = []
    for name in ("DNS", "closed-port"):
        result = run(mutant, urls[name])
        if "Could not resolve host" not in result.stderr and "Failed to connect" not in result.stderr:
            failures.append(name)
    check(failures == ["DNS", "closed-port"],
          f"reverted mutation was not caught: {failures}")
    print("reverted -S mutation: FAIL as expected (DNS and port causes hidden)")
finally:
    server.shutdown()
    server.server_close()

print("package download error paths: OK")
