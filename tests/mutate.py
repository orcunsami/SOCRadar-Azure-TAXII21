#!/usr/bin/env python3
"""Break the code on purpose and prove the tests notice.

Each entry below breaks one invariant, runs the test that should catch it, and
restores the file. A mutation that survives is BLIND and the run exits non-zero.

Bytecode is disabled for the child runs: a same-size mutation applied and
reverted inside one second leaves a .pyc that still looks current, and the next
run would execute the mutated bytecode.

    python3 tests/mutate.py
"""

import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRASH_MARKERS=("TimeoutExpired","ModuleNotFoundError","ImportError","SyntaxError","IndentationError")
MUTATIONS = [
 ("checkpoint advances anyway","FunctionApp/taxii_processor.py",
  '''            if page_failed:''','''            if False:''',
  "tests/test_upload_failure_keeps_checkpoint.py"),
 ("failed counted as skipped","FunctionApp/taxii_processor.py",
  '''        logger.error("Upload failed after %d attempt(s): %d %s",
                     attempt, resp.status_code, resp.text[:500])
        return 0, 0, len(indicators), set()''',
  '''        logger.error("Upload failed after %d attempt(s): %d %s",
                     attempt, resp.status_code, resp.text[:500])
        return 0, len(indicators), 0, set()''',
  "tests/test_upload_failure_keeps_checkpoint.py"),
 ("status always Success","FunctionApp/function_app.py",
  '''            if lost or not result["complete"]:''','''            if False:''',
  "tests/test_audit_status.py"),
 ("Retry-After ignored","FunctionApp/taxii_processor.py",
  '''            wait = min(float(retry_after), MAX_RETRY_SLEEP)''','''            wait = min(2 ** attempt, MAX_RETRY_SLEEP)''',
  "tests/test_retry_policy.py"),
 ("no retry at all","FunctionApp/taxii_processor.py",
  '''MAX_ATTEMPTS = 3''','''MAX_ATTEMPTS = 1''',
  "tests/test_retry_policy.py"),
 ("DCR column removed","azuredeploy.json",
  '''                            {
                                "name": "IndicatorsFailed",
                                "type": "int"
                            },
''','''''',
  "tests/test_audit_schema.py"),
 ("table column removed","azuredeploy.json",
  '''                        {
                            "name": "IndicatorsFailed",
                            "type": "int",
                            "description": "Indicators that never reached Microsoft Sentinel and will be fetched again"
                        },
''','''''',
  "tests/test_audit_schema.py"),
 ("nested table column removed","azuredeploy.json",
  '''                                        {
                                            "name": "IndicatorsFailed",
                                            "type": "int",
                                            "description": "Indicators that never reached Microsoft Sentinel and will be fetched again"
                                        },
''','''''',
  "tests/test_audit_schema.py"),
 ("Status description reverted","azuredeploy.json",
  '''"string",
                            "description": "Run status (Success, PartialSuccess, Failed)"''','''"string",
                            "description": "Run status (Success, Failed)"''',
  "tests/test_audit_schema.py"),
 ("Status description reverted (nested)","azuredeploy.json",
  '''"string",
                                            "description": "Run status (Success, PartialSuccess, Failed)"''','''"string",
                                            "description": "Run status (Success, Failed)"''',
  "tests/test_audit_schema.py"),
 ("failed page writes nothing","FunctionApp/taxii_processor.py",
  """                self.save_checkpoint(cursor, added_after, total_created, pages_fetched)
                complete = False
                break

            # more=true with no cursor""","""                complete = False
                break

            # more=true with no cursor""",
  "tests/test_upload_failure_keeps_checkpoint.py"),
 ("revoked dropped before upload","FunctionApp/stix_parser.py",
  '''    if not stix_obj.get("pattern"):''','''    if not stix_obj.get("pattern") or stix_obj.get("revoked") is True:''',
  "tests/test_revoked_upload.py"),
 ("revoked flag stripped","FunctionApp/stix_parser.py",
  '''NON_STIX_FIELDS = {"date_added", "version", "threat_feed_source_name"}''','''NON_STIX_FIELDS = {"date_added", "version", "threat_feed_source_name", "revoked"}''',
  "tests/test_revoked_upload.py"),
 ("revoked counted when rejected","FunctionApp/taxii_processor.py",
  '''                revoked_ok = len(batch_revoked - rejected) if not failed else 0''','''                revoked_ok = len(batch_revoked) if not failed else 0''',
  "tests/test_revoked_upload.py"),
 ("revoked counted when failed","FunctionApp/taxii_processor.py",
  '''                revoked_ok = len(batch_revoked - rejected) if not failed else 0''','''                revoked_ok = len(batch_revoked - rejected)''',
  "tests/test_revoked_upload.py"),
 ("revoked counted as created","FunctionApp/taxii_processor.py",
  '''                created -= revoked_ok''','''                created -= 0''',
  "tests/test_revoked_upload.py"),
 ("last page keeps stale cursor","FunctionApp/taxii_processor.py",
  '''            elif not more and self._last_date_added:''','''            elif False:''',
  "tests/test_last_page_checkpoint.py"),
 ("marker ignored on fetch","FunctionApp/taxii_processor.py",
  '''                self._last_date_added = resp.headers.get("X-TAXII-Date-Added-Last", "") or ""''','''                self._last_date_added = ""''',
  "tests/test_last_page_checkpoint.py"),
 ("failed page advances cursor","FunctionApp/taxii_processor.py",
  """                self.save_checkpoint(cursor, added_after, total_created, pages_fetched)
                complete = False
                break

            # more=true with no cursor""","""                self.save_checkpoint(next_cursor or cursor, added_after, total_created, pages_fetched)
                complete = False
                break

            # more=true with no cursor""",
  "tests/test_upload_failure_keeps_checkpoint.py"),
 ("pointer reading removed", "azuredeploy.json",
  '''staged() { [ \\"$(shape)\\" = blob ]; }; ''', '''''',
  "tests/test_package_push.py"),
 ("pointer echoed with its SAS", "azuredeploy.json",
  '''staged() { [ \\"$(shape)\\" = blob ]; }; ''', '''staged() { echo \\"$(pointer)\\"; [ \\"$(shape)\\" = blob ]; }; ''',
  "tests/test_package_push.py"),
 ("settings read not retried", "azuredeploy.json",
  '''for wait in $(seq 1 8); ''', '''for wait in $(seq 1 1); ''',
  "tests/test_package_push.py"),
 ("single push attempt", "azuredeploy.json",
  '''for attempt in $(seq 1 6); ''', '''for attempt in $(seq 1 1); ''',
  "tests/test_package_push.py"),
 ("index poll cut to one minute", "azuredeploy.json",
  '''for i in $(seq 1 40); ''', '''for i in $(seq 1 4); ''',
  "tests/test_package_push.py"),
 ("no restart after staging", "azuredeploy.json",
  '''az functionapp restart ''', '''true restart ''',
  "tests/test_package_push.py"),
 ("container log deleted on failure", "azuredeploy.json",
  '''"cleanupPreference": "OnSuccess"''', '''"cleanupPreference": "Always"''',
  "tests/test_package_push.py"),
 ("failed run's evidence expires in an hour", "azuredeploy.json",
  '''"retentionInterval": "PT26H"''', '''"retentionInterval": "PT1H"''',
  "tests/test_package_push.py"),
 ("checkpoint read error swallowed","FunctionApp/taxii_processor.py",
  '''        except ResourceNotFoundError:''','''        except Exception:''',
  "tests/test_checkpoint_read.py"),
 ("more without next keeps looping","FunctionApp/taxii_processor.py",
  '''            if more and not next_cursor:''','''            if False:''',
  "tests/test_last_page_checkpoint.py"),
 ("more without next writes no checkpoint","FunctionApp/taxii_processor.py",
  '''                self.save_checkpoint(cursor, added_after, total_created, pages_fetched)
                complete = False
                break

            # Update cursor.''','''                complete = False
                break

            # Update cursor.''',
  "tests/test_last_page_checkpoint.py"),
 ("incomplete run claims lost indicators","FunctionApp/function_app.py",
  '''                if lost:''','''                if True:''',
  "tests/test_audit_status.py"),
 ("step 3 log claims lost indicators","FunctionApp/function_app.py",
  '''        if total_failed > 0:''','''        if True:''',
  "tests/test_audit_status.py"),
 ("audit post not guarded","FunctionApp/dcr_logger.py",
  '''        except Exception as e:
            logger.warning("DCR ingestion failed: %s", e)
            return''','''        except ZeroDivisionError as e:
            return''',
  "tests/test_audit_post_failure.py"),
 ("budget pause not reported by processor","FunctionApp/taxii_processor.py",
  '''                    paused = True
                    break''','''                    paused = False
                    break''',
  "tests/test_budget_pause.py"),
 ("budget pause not written to audit row","FunctionApp/function_app.py",
  '''                if result.get("paused"):''','''                if False:''',
  "tests/test_audit_status.py"),
 ("checkpoint not saved after a page","FunctionApp/taxii_processor.py",
  '''            self.save_checkpoint(cursor, added_after, total_created, pages_fetched)
            logger.info("Checkpoint saved after page %d", page_num)''','''            logger.info("Checkpoint saved after page %d", page_num)''',
  "tests/test_budget_pause.py"),
 ("harness dedup assert disabled","scripts/portal_test.sh",
  '''if [ "$NOW" != "$BASE" ]; then''','''if false; then''',
  "tests/test_portal_dedup.py"),
 ("harness unseen run counts as a run","scripts/portal_test.sh",
  '''seen within ${MAX_WAIT}s"
    return 1''','''seen within ${MAX_WAIT}s"
    return 0''',
  "tests/test_portal_dedup.py"),
 ("harness unreadable read counts as zero","scripts/portal_test.sh",
  '''        printf 'UNREADABLE'
    fi''','''        printf '0 0'
    fi''',
  "tests/test_portal_dedup.py"),
 ("harness skips the catch-up drain","scripts/portal_test.sh",
  '''[ $DRAIN -lt "${DRAIN_MAX:-6}" ]''','''[ $DRAIN -lt 0 ]''',
  "tests/test_portal_dedup.py"),
 ("harness accepts an empty baseline","scripts/portal_test.sh",
  '''        0\\ *) CHECKPOINT_OK="FAIL (no indicator rows in Log Analytics, nothing to dedup against)" ;;
''','''''',
  "tests/test_portal_dedup.py"),
 ("harness failed run counts as a run","scripts/portal_test.sh",
  '''if [ "$ok" != "True" ]; then''','''if false; then''',
  "tests/test_portal_dedup.py"),
 ("harness ignores the Step 3 verdict","scripts/portal_test.sh",
  '''step3_clean "$step3" && return 0''','''return 0''',
  "tests/test_portal_dedup.py"),
 ("harness checks run 2 only","scripts/portal_test.sh",
  '''for n in 2 3; do''','''for n in 2; do''',
  "tests/test_portal_dedup.py"),
 ("harness unreadable checkpoint passes","scripts/portal_test.sh",
  '''CHECKPOINT_OK="FAIL (checkpoint table unreadable)"''','''CHECKPOINT_OK="PASS"''',
  "tests/test_portal_dedup.py"),
 ("harness not-caught-up passes","scripts/portal_test.sh",
  '''CHECKPOINT_OK="SKIPPED (collection not caught up after $DRAIN catch-up runs)"''','''CHECKPOINT_OK="PASS"''',
  "tests/test_portal_dedup.py"),
 ("harness refused trigger counts as a run","scripts/portal_test.sh",
  '''case "$code" in 200|202) ;; *) return 1 ;; esac''','''case "$code" in 200|202) ;; *) ;; esac''',
  "tests/test_portal_dedup.py"),
 ("harness settles on the first read","scripts/portal_test.sh",
  '''[ $eq -ge "${1:-2}" ]''','''[ $eq -ge 1 ]''',
  "tests/test_portal_dedup.py"),
 ("harness baseline settles on two reads","scripts/portal_test.sh",
  '''BASE=$(ti_settled 3 quiet)''','''BASE=$(ti_settled 2 quiet)''',
  "tests/test_portal_dedup.py"),
 ("harness After-run reads settle on two reads","scripts/portal_test.sh",
  '''NOW=$(ti_settled 3 quiet)''','''NOW=$(ti_settled 2 quiet)''',
  "tests/test_portal_dedup.py"),
 ("harness unsettled baseline fails","scripts/portal_test.sh",
  '''*UNSETTLED) CHECKPOINT_OK="CANNOT-MEASURE (Log Analytics did not settle: $BASE)" ;;''','''*UNSETTLED) CHECKPOINT_OK="FAIL (Log Analytics did not settle: $BASE)" ;;''',
  "tests/test_portal_dedup.py"),
 ('harness baseline read skips the quiet wait',"scripts/portal_test.sh",
  'BASE=$(ti_settled 3 quiet)','BASE=$(ti_settled 3)',
  "tests/test_portal_dedup.py"),
 ('harness After-run read skips the quiet wait',"scripts/portal_test.sh",
  'NOW=$(ti_settled 3 quiet)','NOW=$(ti_settled 3)',
  "tests/test_portal_dedup.py"),
 ('harness quiet condition removed',"scripts/portal_test.sh",
  'if [ "$rec" = 0 ] && [ "$arr" != 0 ] && [ "$arr" != UNREADABLE ]; then printf','if [ "$arr" != 0 ] && [ "$arr" != UNREADABLE ]; then printf',
  "tests/test_portal_dedup.py"),
 ('harness never takes the data as quiet',"scripts/portal_test.sh",
  'if [ "$rec" = 0 ] && [ "$arr" != 0 ] && [ "$arr" != UNREADABLE ]; then printf','if false; then printf',
  "tests/test_portal_dedup.py"),
 ('harness quiet wait has no ceiling',"scripts/portal_test.sh",
  '[ "$(date +%s)" -ge "$ceiling" ] && break','true',
  "tests/test_portal_dedup.py"),
 ('harness waits although nothing was created',"scripts/portal_test.sh",
  '$((LAST_RUN_CREATED + LAST_RUN_REVOKED)) -gt 0 ]; then LAST_CREATED_END','$((LAST_RUN_CREATED + LAST_RUN_REVOKED)) -ge 0 ]; then LAST_CREATED_END',
  "tests/test_portal_dedup.py"),
 ('harness ignores revoked rows when deciding to wait',"scripts/portal_test.sh",
  'if [ $((LAST_RUN_CREATED + LAST_RUN_REVOKED)) -gt 0 ]; then LAST_CREATED_END','if [ $((LAST_RUN_CREATED + 0)) -gt 0 ]; then LAST_CREATED_END',
  "tests/test_portal_dedup.py"),
 ('harness ignores LAW_LAG_SECONDS',"scripts/portal_test.sh",
  'LAW_LAG_SECONDS="${LAW_LAG_SECONDS:-900}"','LAW_LAG_SECONDS=900',
  "tests/test_portal_dedup.py"),
 ('harness quiet window ignores LAW_QUIET_MINUTES',"scripts/portal_test.sh",
  'ago(${LAW_QUIET_MINUTES}m)','ago(1m)',
  "tests/test_portal_dedup.py"),
 ('harness CANNOT-MEASURE exits 0',"scripts/portal_test.sh",
  '    SKIPPED*|CANNOT-MEASURE*) exit 3 ;;','    SKIPPED*|CANNOT-MEASURE*) exit 0 ;;',
  "tests/test_portal_dedup.py"),
 ('harness SKIPPED exits 0',"scripts/portal_test.sh",
  '    SKIPPED*|CANNOT-MEASURE*) exit 3 ;;','    CANNOT-MEASURE*) exit 3 ;;',
  "tests/test_portal_dedup.py"),
 ('harness FAIL row in the summary exits 0',"scripts/portal_test.sh",
  "grep -q '| FAIL' && exit 1","grep -q '| NEVER' && exit 1",
  "tests/test_portal_dedup.py"),
 ('harness unsettled baseline exits 1',"scripts/portal_test.sh",
  '($LAW_BEFORE)"; exit 3 ;;','($LAW_BEFORE)"; exit 1 ;;',
  "tests/test_portal_dedup.py"),
 ('harness unsettled After-run read passes',"scripts/portal_test.sh",
  'CHECKPOINT_OK="CANNOT-MEASURE (Log Analytics did not settle after run','CHECKPOINT_OK="PASS (Log Analytics did not settle after run',
  "tests/test_portal_dedup.py"),
 ('harness unreadable After-run read passes',"scripts/portal_test.sh",
  'CHECKPOINT_OK="FAIL (Log Analytics unreadable after run','CHECKPOINT_OK="PASS (Log Analytics unreadable after run',
  "tests/test_portal_dedup.py"),
 ('harness summary shows the stale Test 2 read',"scripts/portal_test.sh",
  '-> $LAW_LAST (last settled read)','-> $LAW_AFTER (last settled read)',
  "tests/test_portal_dedup.py"),
 ('harness arrival condition removed',"scripts/portal_test.sh",
  'if [ "$rec" = 0 ] && [ "$arr" != 0 ] && [ "$arr" != UNREADABLE ]; then printf','if [ "$rec" = 0 ]; then printf',
  "tests/test_portal_dedup.py"),
 ('harness unreadable arrival read counts as arrived',"scripts/portal_test.sh",
  '[ "$arr" != 0 ] && [ "$arr" != UNREADABLE ]; then printf','[ "$arr" != 0 ]; then printf',
  "tests/test_portal_dedup.py"),
 ('harness arrival asks for the wrong time',"scripts/portal_test.sh",
  'unixtime_seconds_todatetime($LAST_CREATED_END)','unixtime_seconds_todatetime(0)',
  "tests/test_portal_dedup.py"),
 ('harness dedup run loading rows does not fail on the log',"scripts/portal_test.sh",
  'if [ $LOADED -gt 0 ]; then CHECKPOINT_OK','if false; then CHECKPOINT_OK',
  "tests/test_portal_dedup.py"),
 ('harness dedup log check ignores revoked',"scripts/portal_test.sh",
  'LOADED=$((LAST_RUN_CREATED + LAST_RUN_REVOKED))','LOADED=$((LAST_RUN_CREATED + 0))',
  "tests/test_portal_dedup.py"),
 ("harness unseen dedup run ignored","scripts/portal_test.sh",
  'if ! run_import; then CHECKPOINT_OK="FAIL (run $n was not seen)"; break; fi','run_import || true',
  "tests/test_portal_dedup.py"),
 ("harness dedup log check tolerates one row","scripts/portal_test.sh",
  'if [ $LOADED -gt 0 ]; then CHECKPOINT_OK','if [ $LOADED -gt 1 ]; then CHECKPOINT_OK',
  "tests/test_portal_dedup.py"),
 ("onboarding id built with reference(concat(","azuredeploy.json",
  '''reference(extensionResourceId(parameters('WorkspaceResourceId'), 'Microsoft.SecurityInsights/onboardingStates', 'default'), ''',
  '''reference(concat(parameters('WorkspaceResourceId'), '/providers/Microsoft.SecurityInsights/onboardingStates/default'), ''',
  "tests/test_workspace_precheck.py"),
 ("harness waits less than the run budget","scripts/portal_test.sh",
  '''RUN_WAIT_SECONDS=$((RUN_BUDGET_SECONDS + RUN_OVERSHOOT_SECONDS + AI_LAG_SECONDS + INSTANCE_SWAP_SECONDS))''','''RUN_WAIT_SECONDS=420''',
  "tests/test_portal_dedup.py"),
 ("harness wait drops the ingestion lag","scripts/portal_test.sh",
  '''AI_LAG_SECONDS=180 ''','''AI_LAG_SECONDS=0 ''',
  "tests/test_portal_dedup.py"),
 ("harness ignores the pause line","scripts/portal_test.sh",
  '''[ "$LAST_RUN_PAUSED" = "yes" ] && return 0''','''[ "$LAST_RUN_PAUSED" = "never" ] && return 0''',
  "tests/test_portal_dedup.py"),
 ("harness reads the pause from other text","scripts/portal_test.sh",
  '''message has 'time budget reached' |''','''message has 'no such text' |''',
  "tests/test_portal_dedup.py"),
 ("harness ends the drain on an unseen run","scripts/portal_test.sh",
  '''run_import || echo "  Catch-up run $DRAIN was not seen; the checkpoint decides whether another is needed"''','''run_import || break''',
  "tests/test_portal_dedup.py"),
 ("harness takes an unseen catch-up as done","scripts/portal_test.sh",
  '''[ $DRAIN -gt 0 ] && [ "$LAST_RUN_PAUSED" = "unseen" ] && return 0''','''[ $DRAIN -gt 0 ] && [ "$LAST_RUN_PAUSED" = "never" ] && return 0''',
  "tests/test_portal_dedup.py"),
 ("harness cleanup never stops the app","scripts/portal_test.sh",
  '''    if ! az functionapp stop --subscription "$SUBSCRIPTION_ID" --name "$FUNC_APP_NAME" -g "$RESOURCE_GROUP"; then''','''    if ! true; then''',
  "tests/test_portal_dedup.py"),
 ("harness cleanup trap removed","scripts/portal_test.sh",
  '''trap cleanup EXIT
''','''''',
  "tests/test_portal_dedup.py"),
 ("harness stop drops --subscription","scripts/portal_test.sh",
  '''az functionapp stop --subscription "$SUBSCRIPTION_ID" --name''','''az functionapp stop --name''',
  "tests/test_portal_dedup.py"),
 ("harness skips the Stopped readback","scripts/portal_test.sh",
  '''    if [ "$FA_STATE" != "Stopped" ]; then''','''    if false; then''',
  "tests/test_portal_dedup.py"),
 ("harness stop failure not fatal","scripts/portal_test.sh",
  '''may still be billing"; bad=1''','''may still be billing"''',
  "tests/test_portal_dedup.py"),
 ("harness master key back in argv","scripts/portal_test.sh",
  '''-H @"$HDRFILE" -H "Content-Type''','''-H "x-functions-key: $key" -H "Content-Type''',
  "tests/test_portal_dedup.py"),
 ("harness xtrace guard removed","scripts/portal_test.sh",
  '''{ set +x; } 2>/dev/null
''','''''',
  "tests/test_portal_dedup.py"),
 ("harness curl without --max-time","scripts/portal_test.sh",
  '''curl -sS --max-time 60 -o /dev/null''','''curl -sS -o /dev/null''',
  "tests/test_portal_dedup.py"),
 ("workspace toggle defaults to true again","azuredeploy.json",
  '''"DeployNewWorkspace": {
            "type": "bool",
            "defaultValue": false,''','''"DeployNewWorkspace": {
            "type": "bool",
            "defaultValue": true,''',
  "tests/test_workspace_precheck.py"),
 ("credential 401 message back on stdout","azuredeploy.json",
  r'''rejected the username or password (HTTP 401): check TAXIIUsername and TAXIIPassword and deploy again' >&2; exit 1 ;;''',
  r'''rejected the username or password (HTTP 401): check TAXIIUsername and TAXIIPassword and deploy again'; exit 1 ;;''',
  "tests/test_key_check.py"),
 ("a 401 no longer stops the deploy","azuredeploy.json",
  r'''and deploy again' >&2; exit 1 ;;''',
  r'''and deploy again' >&2 ;;''',
  "tests/test_key_check.py"),
 ("password on curl's command line","azuredeploy.json",
  r'''-H 'Accept: application/taxii+json;version=2.1' -K - \"https''',
  r'''-H 'Accept: application/taxii+json;version=2.1' -u \"$tuser:$tpass\" \"https''',
  "tests/test_key_check.py"),
 ("password quote not escaped","azuredeploy.json",
  r'''tpass=$(printf '%s' \"$TAXII_PASSWORD\" | sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g')''',
  r'''tpass=$TAXII_PASSWORD''',
  "tests/test_key_check.py"),
 ("password is a plain environment value","azuredeploy.json",
  r'''"secureValue": "[parameters('TAXIIPassword')]"''',
  r'''"value": "[parameters('TAXIIPassword')]"''',
  "tests/test_key_check.py"),
 ("key check hides why curl failed", "azuredeploy.json",
  r''' || keyrc=$?\n''', r''' || true\n''',
  "tests/test_key_check.py"),
 ("credential check after the package download","azuredeploy.json",
  r'''set -e\n# key check''',
  r'''set -e\ncode=$(curl -s -o /dev/null -L \"$PACKAGE_URL\")\n# key check''',
  "tests/test_key_check.py"),
 ("package URL failure back on stdout","azuredeploy.json",
  r'''echo \"package URL returned HTTP $code\" >&2; exit 1''',
  r'''echo \"package URL returned HTTP $code\"; exit 1''',
  "tests/test_script_messages.py"),
 ("index timeout failure back on stdout","azuredeploy.json",
  r'''no function was indexed in 10 minutes' >&2; exit 1''',
  r'''no function was indexed in 10 minutes'; exit 1''',
  "tests/test_script_messages.py"),
 ("paths: a missing credential goes on","scripts/test_deploy_paths.sh",
  '''if [ -z "$TAXII_USER" ] || [ -z "$TAXII_PASS" ] || [ -z "$API_ROOT" ] || [ -z "$COLLECTION_ID" ]; then''','''if false; then''',
  "tests/test_deploy_paths_script.py"),
 ("paths: password on the az command line","scripts/test_deploy_paths.sh",
  '''--parameters @"${PARAM_FILE:-$CRED_FILE}" ApiRoots''','''--parameters TAXIIPassword="$TAXII_PASS" ApiRoots''',
  "tests/test_deploy_paths_script.py"),
 ("paths: path K deploys with the real password","scripts/test_deploy_paths.sh",
  '''PARAM_FILE="$DEAD_FILE" deploy "$RG_K" path-k''','''deploy "$RG_K" path-k''',
  "tests/test_deploy_paths_script.py"),
 ("rule: IP stamp filter deleted","Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml",
  '''| where SourceSystem == "SOCRadar TAXII"
''','''''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: domain filters on description again","Analytic Rules/SOCRadarTAXIIThreatHuntDomain.yaml",
  '''| where SourceSystem == "SOCRadar TAXII"''','''| where Data.description startswith "SOCRadar"''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: hash key is the Recorded Future form","Analytic Rules/SOCRadarTAXIIThreatHuntHash.yaml",
  '''ObservableKey in ("file:hashes.sha256"''','''ObservableKey in ("file:hashes.'SHA-256'"''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: expired indicators kept","Analytic Rules/SOCRadarTAXIIThreatHuntUrl.yaml",
  '''| where IsActive == true and ValidUntil > now()''','''| where IsActive == true''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: queryPeriod above the 14 day limit","Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml",
  '''queryPeriod: 14d''','''queryPeriod: 15d''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: description format over 3 parameters","Analytic Rules/SOCRadarTAXIIThreatHuntUrl.yaml",
  '''telemetry. Confidence, validity, threat labels and collection are in the custom details.''','''telemetry {{Confidence}} {{ValidUntil}}.''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: 14 day lookback at 15 minute frequency","Analytic Rules/SOCRadarTAXIIThreatHuntDomain.yaml",
  '''queryFrequency: 1h''','''queryFrequency: 15m''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: domain groups by the DNS entity again","Analytic Rules/SOCRadarTAXIIThreatHuntDomain.yaml",
  '''matchingMethod: Selected''','''matchingMethod: AllEntities''',
  "tests/test_threat_hunt_rules.py"),
 ("template: grouping lookback drifts","azuredeploy.json",
  '''"lookbackDuration": "PT1H",
                        "matchingMethod": "Selected",''','''"lookbackDuration": "PT2H",
                        "matchingMethod": "Selected",''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: log window shorter than the frequency","Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml",
  '''let dt_lookBack = 2h;''','''let dt_lookBack = 10m;''',
  "tests/test_threat_hunt_rules.py"),
 ("rule: process rule entity column not projected","Analytic Rules/SOCRadarTAXIIThreatHuntProcessHash.yaml",
  '''columnName: ProcessName''','''columnName: ProcessNames''',
  "tests/test_threat_hunt_rules.py"),
 ("template: IP query drifts from the YAML","azuredeploy.json",
  '''$left.DstIpAddr == $right.MatchKey''','''$left.DstIpAddr == $right.MatchedValue''',
  "tests/test_threat_hunt_rules.py"),
 ("template: local rules also deploy for an external workspace","azuredeploy.json",
  '''"condition": "[and(parameters('EnableThreatHuntRules'), not(variables('isExternalWorkspace')))]"''','''"condition": "[parameters('EnableThreatHuntRules')]"''',
  "tests/test_threat_hunt_rules.py"),
 ("template: severity hardcoded","azuredeploy.json",
  '''
                "severity": "[parameters('ThreatHuntRuleSeverity')]",''','''
                "severity": "Medium",''',
  "tests/test_threat_hunt_rules.py"),
 ("template: threat hunt switch off by default","azuredeploy.json",
  '''"EnableThreatHuntRules": {
            "type": "bool",
            "defaultValue": true,''','''"EnableThreatHuntRules": {
            "type": "bool",
            "defaultValue": false,''',
  "tests/test_threat_hunt_rules.py"),
 ('hunt dedupe: IP rule re-alerts old events', "Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml", '  | where EventKey !in (alerted)\n', '',
  "tests/test_threat_hunt_rules.py"),
 ("hunt dedupe: Domain reads another rule's alerts", "Analytic Rules/SOCRadarTAXIIThreatHuntDomain.yaml", '== "SOCRadar TAXII Threat Hunt - Domain queried"', '== "SOCRadar TAXII Threat Hunt - IP address contacted"',
  "tests/test_threat_hunt_rules.py"),
 ('hunt dedupe: Hash rule drops the EventKey detail', "Analytic Rules/SOCRadarTAXIIThreatHuntHash.yaml", '  EventKey: EventKey\n', '',
  "tests/test_threat_hunt_rules.py"),
 ('hunt dedupe: Url alerted window cut to 1h', "Analytic Rules/SOCRadarTAXIIThreatHuntUrl.yaml", '| where TimeGenerated > ago(4h)', '| where TimeGenerated > ago(1h)',
  "tests/test_threat_hunt_rules.py"),
 ('hunt dedupe: ProcessHash projection drops EventKey', "Analytic Rules/SOCRadarTAXIIThreatHuntProcessHash.yaml", '| project TimeGenerated, EventKey, ', '| project TimeGenerated, ',
  "tests/test_threat_hunt_rules.py"),
 ('hunt dedupe: InboundIP key loses the event time', "Analytic Rules/SOCRadarTAXIIThreatHuntInboundIP.yaml", 'strcat(MatchedValue, "|", HostName, "|", tostring(TimeGenerated))', 'strcat(MatchedValue, "|", HostName)',
  "tests/test_threat_hunt_rules.py"),
 ("hunt dedupe: template IP rule reads another rule's alerts", "azuredeploy.json", '== \\"SOCRadar TAXII Threat Hunt - IP address contacted\\"', '== \\"SOCRadar TAXII Threat Hunt - Domain queried\\"',
  "tests/test_threat_hunt_rules.py"),
 ('hunt dedupe: template ProcessHash drops EventKey detail', "azuredeploy.json", '"ProcessCommandLine": "ProcessCommandLine",\n                    "EventKey": "EventKey"', '"ProcessCommandLine": "ProcessCommandLine"',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: yaml threshold raised', "Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml", 'triggerThreshold: 0', 'triggerThreshold: 5',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: yaml operator flipped', "Analytic Rules/SOCRadarTAXIIThreatHuntDomain.yaml", 'triggerOperator: gt', 'triggerOperator: lt',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: yaml severity raised', "Analytic Rules/SOCRadarTAXIIThreatHuntUrl.yaml", 'severity: Medium', 'severity: High',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: yaml connector renamed', "Analytic Rules/SOCRadarTAXIIThreatHuntHash.yaml", 'connectorId: ThreatIntelligenceUploadIndicatorsAPI', 'connectorId: ThreatIntelligence',
  "tests/test_threat_hunt_rules.py"),
 ('hunt incident: yaml closed incidents reopen', "Analytic Rules/SOCRadarTAXIIThreatHuntInboundIP.yaml", 'reopenClosedIncident: false', 'reopenClosedIncident: true',
  "tests/test_threat_hunt_rules.py"),
 ('hunt incident: yaml createIncident off', "Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml", 'createIncident: true', 'createIncident: false',
  "tests/test_threat_hunt_rules.py"),
 ('hunt incident: yaml grouping look back widened', "Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml", '    lookbackDuration: 1h', '    lookbackDuration: 5h',
  "tests/test_threat_hunt_rules.py"),
 ('hunt incident: yaml matching method changed', "Analytic Rules/SOCRadarTAXIIThreatHuntIP.yaml", '    matchingMethod: AllEntities', '    matchingMethod: AnyAlert',
  "tests/test_threat_hunt_rules.py"),
 ('hunt incident: Domain groups without the host', "Analytic Rules/SOCRadarTAXIIThreatHuntDomain.yaml", '      - IP\n      - Host\n', '      - IP\n',
  "tests/test_threat_hunt_rules.py"),
 ('hunt incident: template Domain closed incidents reopen', "azuredeploy.json", '"reopenClosedIncident": false,\n                        "lookbackDuration": "PT1H",\n                        "matchingMethod": "Selected",', '"reopenClosedIncident": true,\n                        "lookbackDuration": "PT1H",\n                        "matchingMethod": "Selected",',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: template threshold raised', "azuredeploy.json", '\n                "triggerThreshold": 0,', '\n                "triggerThreshold": 5,',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: template operator flipped', "azuredeploy.json", '\n                "triggerOperator": "GreaterThan",', '\n                "triggerOperator": "LessThan",',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: template suppression on', "azuredeploy.json", '\n                "suppressionEnabled": false,', '\n                "suppressionEnabled": true,',
  "tests/test_threat_hunt_rules.py"),
 ('hunt trigger: external-workspace copy suppression on', "azuredeploy.json", '\n                                "suppressionEnabled": false,', '\n                                "suppressionEnabled": true,',
  "tests/test_threat_hunt_rules.py"),
 ('hunt text: yaml display name with a literal backslash-n', "Analytic Rules/SOCRadarTAXIIThreatHuntUrl.yaml", "alertDisplayNameFormat: 'SOCRadar TAXII {{IndicatorType}} match: {{MatchedValue}}'", "alertDisplayNameFormat: 'SOCRadar TAXII\\n{{IndicatorType}} match: {{MatchedValue}}'",
  "tests/test_threat_hunt_rules.py"),
 ("stix batch slicing widened", "FunctionApp/taxii_processor.py",
  'BATCH_SIZE = 100', 'BATCH_SIZE = 101', "tests/test_stix_upload.py"),
 ("stix 500 not retried", "FunctionApp/taxii_processor.py",
  'RETRYABLE_STATUS = (429, 500, 502, 503, 504)',
  'RETRYABLE_STATUS = (429, 502, 503, 504)', "tests/test_stix_upload.py"),
 ("stix management scope changed", "FunctionApp/taxii_processor.py",
  'self.credential.get_token("https://management.azure.com/.default")',
  'self.credential.get_token("https://graph.microsoft.com/.default")', "tests/test_stix_upload.py"),
 ("stix upload timeout changed", "FunctionApp/taxii_processor.py",
  'requests.post(url, headers=headers, json=body, timeout=60)',
  'requests.post(url, headers=headers, json=body, timeout=30)', "tests/test_stix_upload.py"),
 ("stix product endpoint reverted", "FunctionApp/taxii_processor.py",
  '''SENTINEL_UPLOAD_URL = "https://api.ti.sentinel.azure.com/workspaces/{workspace_id}/threat-intelligence-stix-objects:upload"''',
  '''SENTINEL_UPLOAD_URL = "https://sentinelus.azure-api.net/workspaces/{workspace_id}/threatintelligenceindicators:upload"''',
  "tests/test_stix_upload.py"),
 ("stix API version reverted", "FunctionApp/taxii_processor.py",
  '''url += "?api-version=2024-02-01-preview"''', '''url += "?api-version=2022-07-01"''',
  "tests/test_stix_upload.py"),
 ("stix legacy envelope key", "FunctionApp/taxii_processor.py",
  '''            "stixobjects": indicators,''', '''            "indicators": indicators,''',
  "tests/test_stix_upload.py"),
 ("stix source impersonates Sentinel", "FunctionApp/taxii_processor.py",
  '''            "sourcesystem": "SOCRadar TAXII",''', '''            "sourcesystem": "Microsoft Sentinel",''',
  "tests/test_stix_upload.py"),
 ("stix accepts 101 objects", "FunctionApp/taxii_processor.py",
  '''        if len(indicators) > 100:''', '''        if len(indicators) > 101:''',
  "tests/test_stix_upload.py"),
 ("stix rejections ignored", "FunctionApp/taxii_processor.py",
  '''                        rejected.add(index)''', '''                        pass''',
  "tests/test_stix_upload.py"),
 ("stix rejection index shifted", "FunctionApp/taxii_processor.py",
  '''                        rejected.add(index)''', '''                        rejected.add(index + 1)''',
  "tests/test_stix_upload.py"),
 ("stix boolean index accepted", "FunctionApp/taxii_processor.py",
  '''                        if type(index) is not int or not 0 <= index < len(indicators):''',
  '''                        if type(index) is not int and not 0 <= index < len(indicators):''',
  "tests/test_stix_upload.py"),
 ("stix malformed 200 accepted", "FunctionApp/taxii_processor.py",
  '''                    if not isinstance(result, dict) or not isinstance(result.get("errors"), list):
                        raise ValueError("Invalid upload response")
                    errors = result["errors"]''',
  '''                    if not isinstance(result, dict) or not isinstance(result.get("errors", []), list):
                        raise ValueError("Invalid upload response")
                    errors = result.get("errors", [])''',
  "tests/test_stix_upload.py"),
 ("stix failed page advances checkpoint", "FunctionApp/taxii_processor.py",
  '''                self.save_checkpoint(cursor, added_after, total_created, pages_fetched)
                complete = False
                break

            # more=true with no cursor''',
  '''                self.save_checkpoint(next_cursor or cursor, added_after, total_created, pages_fetched)
                complete = False
                break

            # more=true with no cursor''',
  "tests/test_stix_upload.py"),
 ("stix retry cap widened", "FunctionApp/taxii_processor.py",
  '''MAX_ATTEMPTS = 3''', '''MAX_ATTEMPTS = 10''', "tests/test_stix_upload.py"),
 ('restart even when the platform reloaded the package','azuredeploy.json',
  r'''if indexed; then echo \"the platform reloaded''', r'''if false; then echo \"the platform reloaded''',
  'tests/test_first_run_not_cut.py'),
 ('platform wait cut to 10 seconds','azuredeploy.json',
  r'''for w in $(seq 1 12); do sleep 10;''', r'''for w in $(seq 1 1); do sleep 10;''',
  'tests/test_first_run_not_cut.py'),
 ('sleeping host woken by a restart','azuredeploy.json',
  r'''[ -n \"$HOST\" ] && curl -s -o /dev/null -m 30 \"https://$HOST/\" || true;''', r'''az functionapp restart --name \"$FA_NAME\" --resource-group \"$RG_NAME\" -o none || true;''',
  'tests/test_first_run_not_cut.py'),
 ('sleeping host never woken','azuredeploy.json',
  r'''[ -n \"$HOST\" ] && curl -s -o /dev/null -m 30 \"https://$HOST/\" || true;''', r'''true;''',
  'tests/test_first_run_not_cut.py'),
 ('old checkpoint accepted as this run','azuredeploy.json',
  r'''\"$RUN_START\" \"$lr\"''', r'''\"1970-01-01T00:00:00.000Z\" \"$lr\"''',
  'tests/test_first_run_not_cut.py'),
 ('unindexed app after restart not fatal','azuredeploy.json',
  r'''indexed || { echo 'the package is staged but no function was indexed in 10 minutes' >&2; exit 1; }; ''', r'''''',
  'tests/test_first_run_not_cut.py'),
]
# optional filter: `python3 tests/mutate.py hunt` runs only the mutations of the threat hunting rules (the full list takes about an hour)
ONLY=sys.argv[1] if len(sys.argv)>1 else ""
if ONLY:
    MUTATIONS=[m for m in MUTATIONS if ONLY in m[0] or ONLY in m[4]]
# pre-gate: replace(old,new,1) breaks the first hit, so an anchor that is not unique mutates the wrong place
bad=[(n,p,open(os.path.join(REPO,p),encoding='utf-8').read().count(o)) for n,p,o,_,_ in MUTATIONS]
bad=[b for b in bad if b[2]!=1]
if bad:
    for n,p,c in bad: print("ABORT %-28s anchor occurs %d times in %s (need exactly 1)"%(n,c,p))
    sys.exit(2)
blind=[]
for name,path,old,new,test in MUTATIONS:
    full=os.path.join(REPO,path)
    orig=open(full,encoding='utf-8').read()
    if old not in orig:
        print("SKIP  %-28s anchor not found in %s"%(name,path)); blind.append(name); continue
    mutant=orig.replace(old,new,1)
    # a mutant that is not valid shell is "caught" for the wrong reason
    if path.endswith('.sh') and subprocess.run(['bash','-n'],input=mutant,text=True,capture_output=True).returncode:
        print("INVALID %-26s mutant fails bash -n"%name); blind.append(name); continue
    try:
        open(full,'w',encoding='utf-8').write(mutant)
        try:
            r=subprocess.run([sys.executable,test],cwd=REPO,capture_output=True,text=True,timeout=300,env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1"))
            rc=r.returncode
            # a crash under load (timeout inside the test, import error) is not a catch
            if rc and any(m in (r.stdout+r.stderr) for m in CRASH_MARKERS):
                rc=125
        except subprocess.TimeoutExpired:
            rc=124
    finally:
        open(full,'w',encoding='utf-8').write(orig)
    if rc in (124,125):   # a timeout or a crash is not a catch
        print("ERROR %-28s %s timed out or crashed, not a catch"%(name,test)); blind.append(name); continue
    if rc==0:
        print("BLIND %-28s %s still passed"%(name,test)); blind.append(name)
    else:
        print("caught %-27s %s"%(name,test))
print("\nblind:",len(blind),"of",len(MUTATIONS))
sys.exit(1 if blind else 0)
