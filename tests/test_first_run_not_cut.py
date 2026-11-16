#!/usr/bin/env python3
"""The deployment script must never cut the first import short.

Measured 16 Nov 2026: the script wrote the package pointer, the platform
restarted the host on its own five seconds later and the first import began, and
eleven seconds after that the script restarted the app unconditionally. The
first import (61 batches, 5437 indicators) died without an audit row.

But the pointer write does not always restart the host: another run showed the
function absent for seven minutes until an explicit restart. So the script now
waits for the platform, restarts only when no function was indexed, and then
confirms the first import by its checkpoint, waking a sleeping host with a
request instead of a restart.

This test runs the tail of the real deploymentScript body under bash with the
Azure calls replaced by stubs, and records what the script did.
"""

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(os.path.dirname(HERE), "azuredeploy.json")

failures = []
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        failures.append(message)


with open(TEMPLATE) as handle:
    root = json.load(handle)
scripts = [r for r in root["resources"] if r.get("type") == "Microsoft.Resources/deploymentScripts"]
check(len(scripts) == 1, "expected exactly 1 deploymentScript, found %d" % len(scripts))
body = scripts[0]["properties"]["scriptContent"]

MARK = "echo 'waiting up to 2 minutes for the platform to reload"
check(MARK in body, "the script no longer waits for the platform before it considers a restart")
check("RUN_START=" in body and body.index("RUN_START=") < body.index("az storage blob upload"),
      "RUN_START is not taken before the package is staged: a checkpoint left by an earlier "
      "deployment could be mistaken for this run's")
check(body.count("functionapp restart") == 1,
      "the script must contain exactly one restart call, found %d" % body.count("functionapp restart"))
check("started()" in body and body.index("functionapp restart") < body.index("started()"),
      "a restart after the first-import check would cut the import the check just confirmed")

# The window has to be long enough for the platform to act: the measured automatic restart came
# 5 seconds after the pointer write, the measured silence lasted 7 minutes. A window of a few
# seconds would restart a healthy host that was merely about to reload.
import re
win = re.search(r"for w in \$\(seq 1 (\d+)\); do sleep (\d+);", body)
check(win is not None and int(win.group(1)) * int(win.group(2)) >= 90,
      "the wait for the platform's own reload is %s seconds, shorter than the 90 needed so a "
      "host that is about to reload is not restarted on top of it"
      % (int(win.group(1)) * int(win.group(2)) if win else "missing"))

if MARK not in body:
    print("\n".join("  - %s" % f for f in failures))
    sys.exit(1)
tail = body[body.index(MARK):]

STUBS = r'''
set -e
FA_NAME=app; RG_NAME=rg; CONN=cs; RUN_START=2026-11-16T10:00:00.000Z
sleep() { :; }
n_of() { [ -f "$1" ] && wc -l < "$1" | tr -d ' ' || echo 0; }
count() { indexed && echo 1 || echo 0; }
indexed() {
  case "$INDEX_MODE" in
    itself) return 0 ;;
    after_restart) [ "$(n_of "$STATE/restart")" -ge 1 ] ;;
    never) return 1 ;;
  esac
}
curl() { echo ping >> "$STATE/ping"; }
az() {
  case "$1 $2" in
    "functionapp restart") echo restart >> "$STATE/restart" ;;
    "functionapp show") echo app.azurewebsites.net ;;
    "storage entity")
      case "$CHECKPOINT" in
        none) echo None ;;
        stale) echo 2026-11-16T09:59:59.000Z ;;
        fresh_after_*) [ "$(n_of "$STATE/ping")" -ge "${CHECKPOINT#fresh_after_}" ] && echo 2026-11-16T10:03:00.000Z || echo None ;;
      esac ;;
  esac
}
'''


def run(index_mode, checkpoint):
    with tempfile.TemporaryDirectory() as state:
        env = dict(os.environ, INDEX_MODE=index_mode, CHECKPOINT=checkpoint, STATE=state)
        proc = subprocess.run(["bash", "-c", STUBS + tail], capture_output=True, text=True,
                               timeout=30, env=env)

        def n(name):
            path = os.path.join(state, name)
            return len(open(path).read().split()) if os.path.exists(path) else 0
        return proc.returncode, n("restart"), n("ping"), proc.stdout + proc.stderr


# 1. The platform reloaded the package itself and the import is running: no restart at all.
rc, restarts, pings, out = run("itself", "fresh_after_0")
check(rc == 0 and restarts == 0,
      "the platform reloaded the package and the import was running, yet the script restarted "
      "the app %d time(s) (exit %d): that is the cut this test exists for" % (restarts, rc))
check("the first import is running" in out, "the running first import was not recognised: %r" % out[-200:])

# 2. A sleeping host: the checkpoint shows up only after requests. Wake it, never restart it.
rc, restarts, pings, out = run("itself", "fresh_after_3")
check(rc == 0 and restarts == 0 and pings == 3,
      "a host that needs waking was handled with %d restart(s) and %d request(s); expected 0 and 3"
      % (restarts, pings))

# 3. The platform did not reload the package: exactly one restart, then success.
rc, restarts, pings, out = run("after_restart", "fresh_after_1")
check(rc == 0 and restarts == 1,
      "no function was indexed: expected exactly 1 restart and exit 0, got %d and exit %d"
      % (restarts, rc))

# 4. Nothing ever indexes: one restart, then a loud failure.
rc, restarts, pings, out = run("never", "none")
check(rc != 0 and restarts == 1,
      "no function ever indexed: expected exit != 0 after exactly 1 restart, got exit %d and %d "
      "restart(s)" % (rc, restarts))

# 5. A checkpoint older than this run is not evidence of this run.
rc, restarts, pings, out = run("itself", "stale")
check("the first import is running" not in out,
      "a checkpoint from before this deployment was accepted as proof that the first import started")
check(rc == 0 and restarts == 0 and pings >= 10,
      "with no new checkpoint the script should keep waking the host and finish without a restart: "
      "exit %d, %d restart(s), %d request(s)" % (rc, restarts, pings))
check("wrote no checkpoint" in out,
      "the script reported nothing when the first import could not be confirmed")

# 6. No checkpoint at all: same verdict, never claims success.
rc, restarts, pings, out = run("itself", "none")
check("the first import is running" not in out and "wrote no checkpoint" in out,
      "an absent checkpoint was reported as a running import")

print("\n".join("  - %s" % f for f in failures))
if failures:
    print("%d problem(s) in %d checks." % (len(failures), checks))
    sys.exit(1)
print("first run: never restarted once running, host woken by request (%d checks)" % checks)
