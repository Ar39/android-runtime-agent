"""Independent verification of raw posture messages; no script-generated verdicts."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from ..scripts.models import compute_script_hash
from ..active.canary import controlled_canary
from .assessment import classify_url
from .models import PostureObservation, verified_identity_errors

SETTING_METHODS = {
    "javaScriptEnabled": ("getJavaScriptEnabled", bool),
    "allowFileAccess": ("getAllowFileAccess", bool),
    "allowContentAccess": ("getAllowContentAccess", bool),
    "allowFileAccessFromFileURLs": ("getAllowFileAccessFromFileURLs", bool),
    "allowUniversalAccessFromFileURLs": ("getAllowUniversalAccessFromFileURLs", bool),
    "mixedContentMode": ("getMixedContentMode", int),
    "safeBrowsingEnabled": ("getSafeBrowsingEnabled", bool),
    "domStorageEnabled": ("getDomStorageEnabled", bool),
}
INTERFACE_METHODS = {
    "WebView.addJavascriptInterface": ("addJavascriptInterface", "REGISTERED"),
    "WebView.removeJavascriptInterface": ("removeJavascriptInterface", "REMOVED"),
}
ACTIVE_ACTIVITY_STATES = {"CREATED", "NEW_INTENT", "STARTED", "RESUMED", "PAUSED", "STOPPED"}
ANCHOR_METHODS = {
    "WebView.$init": "$init", "WebView.loadUrl": "loadUrl", "WebView.loadData": "loadData",
    "WebView.loadDataWithBaseURL": "loadDataWithBaseURL", "WebView.setWebViewClient": "setWebViewClient",
    "WebViewClient.shouldOverrideUrlLoading": "shouldOverrideUrlLoading",
    "WebViewClient.onPageStarted": "onPageStarted",
    "WebViewClient.onPageFinished": "onPageFinished",
}
NAVIGATION_METHODS = {
    "WebView.loadUrl": "loadUrl", "WebView.loadData": "loadData",
    "WebView.loadDataWithBaseURL": "loadDataWithBaseURL",
}


def _time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezone required")
    return parsed


def _file(path):
    path = Path(path)
    data = path.read_bytes()
    try:
        display_path = str(path.relative_to(Path.cwd()))
    except ValueError:
        display_path = str(path)
    return {"path": display_path, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}


def _observation(kind, prop, value, status, method, payload, message, ref, scope="TARGET_ACTIVITY", **extra):
    return PostureObservation(
        observation_type=kind, property=prop, observed_value=value, collection_status=status,
        source_method=method, webview_instance_id=payload.get("webview_instance_id"),
        activity_instance_id=payload.get("activity_instance_id"), dispatch_id=payload["dispatch_id"],
        timestamp=_time(message["timestamp"]), event_monotonic_ms=payload.get("event_monotonic_ms"),
        evidence_ref=ref, scope=scope, **extra,
    )


def verify_posture_execution(validation_path, task_path, evidence_path, source_path, execution_path):
    validation_doc = json.loads(Path(validation_path).read_text())
    validation = validation_doc["validation"]
    task_document = json.loads(Path(task_path).read_text())
    evidence = json.loads(Path(evidence_path).read_text())
    registered_source = Path(source_path).read_text()
    execution_source = Path(execution_path).read_text()
    artifact = validation["script_artifact"]
    intent = dict(validation["intent"])
    if not intent.get("string_extras"):
        intent.pop("string_extras", None)
    target = validation["target"]
    dispatch_id = intent["dispatch_id"]
    execution_id = evidence.get("execution_id")
    expected_binding = {
        "validation_id": validation["validation_id"], "task_id": task_document["task"]["task_id"],
        "session_id": validation["session_id"], **intent,
    }
    if validation.get("file_access_fixture") is not None:
        expected_binding["file_access_fixture"] = validation["file_access_fixture"]
        expected_binding["file_access_canary"] = controlled_canary()
    checks = {
        "execution_identity_valid": evidence.get("execution_id") == task_document["result"].get("script_execution_id"),
        "task_result_succeeded": task_document["result"].get("status") == "SUCCEEDED",
        "script_completed": evidence.get("execution_status") == "SCRIPT_COMPLETED",
        "evidence_task_identity_valid": evidence.get("task_id") == task_document["task"].get("task_id") == task_document["result"].get("task_id"),
        "script_identity_valid": evidence.get("script_id") == artifact.get("script_id"),
        "artifact_hash_valid": compute_script_hash(registered_source) == artifact["script_hash"] == evidence.get("script_hash"),
        "archived_source_valid": registered_source == artifact["source"],
        "execution_source_hash_valid": hashlib.sha256(execution_source.encode()).hexdigest() == evidence.get("execution_source_hash"),
        "execution_source_binding_valid": execution_source.endswith(registered_source),
        "task_validation_binding_valid": task_document["task"]["metadata"].get("active_validation_id") == validation["validation_id"],
        "session_target_binding_valid": evidence.get("session_id") == validation["session_id"]
            and evidence.get("device_serial") == target["device_serial"]
            and evidence.get("package_name") == target["package_name"]
            and evidence.get("process_identity") == target["process_identity"],
        "apk_identity_valid": intent.get("apk_sha256") and len(intent["apk_sha256"]) == 64,
    }
    messages = evidence.get("frida_messages") or []
    observations = task_document["result"].get("observations") or []
    refs_seen = set()
    declared_refs = evidence.get("observation_refs") or []
    refs_valid = len(observations) == len(messages) and len(declared_refs) == len(set(declared_refs))
    parsed = []
    last_wall = None
    for index, message in enumerate(messages, 1):
        ref = f"script://{execution_id}/message/{index}"
        payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
        try:
            wall = _time(message.get("timestamp", ""))
        except (ValueError, TypeError, AttributeError):
            wall = None
        valid = (
            message.get("sequence") == index and message.get("evidence_ref") == ref
            and ref not in refs_seen and message.get("message_type") == "send"
            and payload.get("binding") == expected_binding and wall is not None
            and ref in declared_refs
            and (last_wall is None or wall is None or wall >= last_wall)
        )
        if index <= len(observations):
            observation = observations[index - 1]
            valid = valid and observation.get("evidence_ref") == ref and observation.get("data", {}).get("payload") == payload
        else:
            valid = False
        refs_valid = refs_valid and valid
        refs_seen.add(message.get("evidence_ref"))
        parsed.append((index, message, payload, wall, ref))
        if wall is not None:
            last_wall = wall
    checks["message_evidence_refs_valid"] = refs_valid
    installed = set()
    if parsed and parsed[0][2].get("type") == "hooks_installed":
        unavailable = {item.get("hook") for item in parsed[0][2].get("unavailable") or [] if isinstance(item, dict)}
        installed = set(parsed[0][2].get("installed") or []) - unavailable
    checks["raw_hook_evidence_valid"] = bool(
        parsed and parsed[0][2].get("type") == "hooks_installed"
        and {"Activity.onCreate", "Activity.onNewIntent", "WebView.$init", "WebView.loadUrl"} <= installed
    )
    receipts = {}
    destroyed_activities = set()
    webview_anchors = {}
    instances = {}
    instance_errors = []
    debugging = None
    debugging_seen = False
    dispatch_mono = None
    dispatch_boundary = None
    intent_sent_boundary = None
    runtime_complete_boundary = None
    file_access_events = []
    file_access_errors = []
    file_access_unsupported = []
    renderer_hooks = []
    raw_valid = True

    def target_receipt(payload, index, wall):
        mono = payload.get("event_monotonic_ms")
        key = (dispatch_id, payload.get("activity_instance_id"))
        receipt = receipts.get(key)
        return bool(
            key not in destroyed_activities
            and payload.get("activity_lifecycle_state") in ACTIVE_ACTIVITY_STATES
            and payload.get("dispatch_id") == dispatch_id and dispatch_mono is not None
            and type(mono) is int and mono >= dispatch_mono and receipt is not None
            and payload.get("activity_lifecycle_state") != "DESTROYED"
            and receipt["index"] < index and mono > receipt["mono"] and wall is not None
            and receipt["wall"] is not None and wall >= receipt["wall"]
        )

    def instance_for(wid, aid):
        if not isinstance(wid, str) or not wid or not isinstance(aid, str) or not aid:
            instance_errors.append("WebView/Activity instance identity is required")
            return None
        if wid not in instances:
            instances[wid] = {"webview_instance_id": wid, "activity_instance_id": aid,
                              "controlled_fixture_id": None,
                              "properties": [], "interfaces": [], "navigations": []}
        elif instances[wid]["activity_instance_id"] != aid:
            instance_errors.append("WebView instance was reused across different Activity instances")
            return None
        return instances[wid]

    def bind_controlled_fixture(instance, payload):
        fixture_id = payload.get("controlled_fixture_id")
        if fixture_id is not None and (not isinstance(fixture_id, str) or not fixture_id):
            instance_errors.append("Invalid controlled Fixture identity")
            return False
        previous = instance.get("controlled_fixture_id")
        if previous is not None and fixture_id is not None and previous != fixture_id:
            instance_errors.append("WebView controlled Fixture identity changed")
            return False
        if fixture_id is not None:
            instance["controlled_fixture_id"] = fixture_id
        return True

    for index, message, payload, wall, ref in parsed:
        kind = payload.get("type")
        if kind == "dispatch_started":
            mono = payload.get("dispatch_monotonic_ms")
            if (payload.get("dispatch_id") == dispatch_id and type(mono) is int and mono >= 0
                    and checks["raw_hook_evidence_valid"] and index > 1 and wall is not None):
                dispatch_mono = mono
                dispatch_boundary = {"index": index, "wall": wall, "mono": mono}
        elif kind == "intent_sent":
            if (dispatch_boundary is not None and index > dispatch_boundary["index"]
                    and payload.get("dispatch_id") == dispatch_id and wall is not None):
                intent_sent_boundary = {"index": index, "wall": wall}
        elif kind == "runtime_task_complete":
            if intent_sent_boundary is not None and index > intent_sent_boundary["index"] and payload.get("sent") is True:
                runtime_complete_boundary = {"index": index, "wall": wall}
        elif kind == "activity_received":
            aid = payload.get("activity_instance_id")
            mono = payload.get("event_monotonic_ms")
            state = payload.get("activity_lifecycle_state")
            key = (payload.get("dispatch_id"), aid)
            identity_valid = (
                checks["execution_identity_valid"] and checks["script_identity_valid"]
                and message.get("evidence_ref") == ref and payload.get("binding") == expected_binding
                and payload.get("dispatch_id") == dispatch_id and isinstance(aid, str) and aid
            )
            if not identity_valid:
                continue
            if state == "DESTROYED":
                destroyed_activities.add((dispatch_id, aid))
                receipts.pop((dispatch_id, aid), None)
                continue
            if (dispatch_id, aid) in destroyed_activities or state not in ACTIVE_ACTIVITY_STATES:
                instance_errors.append(f"Invalid or destroyed Activity Receipt lifecycle at message {index}")
                continue
            previous = receipts.get((dispatch_id, aid))
            valid = (
                payload.get("component") == intent["component"] and type(mono) is int
                and dispatch_boundary is not None and intent_sent_boundary is not None
                and index > intent_sent_boundary["index"] and mono >= dispatch_mono
                and wall is not None and wall >= intent_sent_boundary["wall"]
                and payload.get("action") == intent["action"] and payload.get("data_uri") == intent["data_uri"]
                and payload.get("pid") == target["pid"]
                and payload.get("hook") in {"Activity.onCreate", "Activity.onNewIntent"}
                and payload.get("hook") in installed
                and (previous is None or mono >= previous["mono"] and wall >= previous["wall"])
            )
            if not valid:
                instance_errors.append(f"Invalid Activity Receipt at message {index}")
                continue
            if (dispatch_id, aid) not in receipts:
                receipts[(dispatch_id, aid)] = {
                    "index": index, "wall": wall, "mono": mono, "lifecycle": state,
                }
        elif kind == "webview_invocation":
            wid = payload.get("webview_instance_id") or payload.get("webview_instance")
            aid = payload.get("activity_instance_id")
            method = payload.get("method")
            hook = payload.get("hook")
            mono = payload.get("event_monotonic_ms")
            activity_key = (payload.get("dispatch_id"), aid)
            if payload.get("activity_lifecycle_state") == "DESTROYED":
                if isinstance(aid, str) and aid:
                    destroyed_activities.add(activity_key)
                    receipts.pop(activity_key, None)
                instance_errors.append(f"Destroyed Activity Invocation at message {index}")
                continue
            if (not checks["execution_identity_valid"] or not checks["script_identity_valid"]
                    or message.get("evidence_ref") != ref or payload.get("binding") != expected_binding
                    or not target_receipt(payload, index, wall)
                    or not isinstance(wid, str) or not wid or not isinstance(aid, str) or not aid
                    or hook not in ANCHOR_METHODS or ANCHOR_METHODS.get(hook) != method
                    or hook not in installed or type(mono) is not int):
                instance_errors.append(f"Invalid WebView Invocation Anchor at message {index}")
                continue
            key = (dispatch_id, wid, aid)
            previous = webview_anchors.get(key)
            if previous is not None and (mono < previous["mono"] or index <= previous["index"]):
                instance_errors.append(f"Backward WebView Anchor time/order at message {index}")
                continue
            webview_anchors[key] = {"index": index, "wall": wall, "mono": mono, "hook": hook, "method": method}
            if hook not in NAVIGATION_METHODS or NAVIGATION_METHODS[hook] != method:
                continue
            url = payload.get("observed_url")
            if url is not None and not isinstance(url, str):
                instance_errors.append(f"Invalid navigation URL at message {index}")
                continue
            item = _observation("NAVIGATION", "navigationUrl", url, "OBSERVED", method, payload, message, ref,
                                **classify_url(url))
            target_instance = instance_for(wid, aid)
            if target_instance is not None and bind_controlled_fixture(target_instance, payload):
                target_instance["navigations"].append(item)
        elif kind == "webview_settings_observation":
            wid, aid = payload.get("webview_instance_id"), payload.get("activity_instance_id")
            properties = payload.get("properties")
            anchor = webview_anchors.get((dispatch_id, wid, aid))
            mono = payload.get("event_monotonic_ms")
            if (not target_receipt(payload, index, wall) or anchor is None
                    or type(mono) is not int or mono <= anchor["mono"] or index <= anchor["index"]
                    or wall is None or wall < anchor["wall"]
                    or payload.get("attribution_hint") != "UNSPECIFIED" or not isinstance(properties, list)):
                instance_errors.append(f"Settings message {index} lacks exact WebView/Activity attribution")
                continue
            by_name = {}
            for prop in properties:
                name = prop.get("property")
                if name in by_name or name not in SETTING_METHODS:
                    instance_errors.append(f"Duplicate or unknown Setting at message {index}")
                    continue
                by_name[name] = prop
            if set(by_name) != set(SETTING_METHODS):
                instance_errors.append(f"Settings message {index} does not contain all eight required Getters")
            canonical = []
            for name, (getter, value_type) in SETTING_METHODS.items():
                prop = by_name.get(name)
                if prop is None:
                    continue
                status = prop.get("collection_status")
                value = prop.get("observed_value")
                valid_status = status in {"OBSERVED", "UNSUPPORTED", "UNAVAILABLE", "ERROR"}
                valid_value = (type(value) is value_type) if status == "OBSERVED" else value is None
                if prop.get("source_method") != getter or not valid_status or not valid_value:
                    instance_errors.append(f"Invalid raw Getter value/status for {name} at message {index}")
                    continue
                canonical.append(_observation("SETTING", name, value, status, getter, payload, message, ref,
                                              error=prop.get("error")))
            target_instance = instance_for(wid, aid)
            if target_instance is not None and bind_controlled_fixture(target_instance, payload):
                target_instance["properties"].extend(canonical)
        elif kind == "webview_debugging_observation":
            prop = payload.get("property") or {}
            status = prop.get("collection_status")
            value = prop.get("observed_value")
            valid = (
                not debugging_seen and payload.get("scope") == "PROCESS_GLOBAL"
                and payload.get("dispatch_id") == dispatch_id and prop.get("property") == "webContentsDebuggingEnabled"
                and prop.get("source_method") == "WebView.isWebContentsDebuggingEnabled"
                and status in {"OBSERVED", "UNSUPPORTED", "UNAVAILABLE", "ERROR"}
                and ((type(value) is bool) if status == "OBSERVED" else value is None)
            )
            if not valid:
                instance_errors.append(f"Invalid process-global Debugging Evidence at message {index}")
                continue
            debugging_seen = True
            status = "UNSUPPORTED"
            value = None
            prop["error"] = "Android exposes no public read-only Web contents debugging Getter"
            debugging = _observation("DEBUGGING", "webContentsDebuggingEnabled", value, status,
                                     "WebView.isWebContentsDebuggingEnabled", payload, message, ref, scope="PROCESS_GLOBAL",
                                     error=prop.get("error"))
        elif kind == "javascript_interface_observation":
            wid, aid = payload.get("webview_instance_id"), payload.get("activity_instance_id")
            hook = payload.get("hook")
            expected = INTERFACE_METHODS.get(hook)
            event = payload.get("event")
            interface_class = payload.get("interface_class")
            name = payload.get("interface_name")
            anchor = webview_anchors.get((dispatch_id, wid, aid))
            mono = payload.get("event_monotonic_ms")
            if (expected is None or expected != (payload.get("method"), event) or hook not in installed
                    or not target_receipt(payload, index, wall) or anchor is None
                    or type(mono) is not int or mono <= anchor["mono"] or index <= anchor["index"]
                    or wall is None or wall < anchor["wall"]
                    or not isinstance(name, str) or not name
                    or event == "REGISTERED" and not isinstance(interface_class, str)
                    or event == "REMOVED" and interface_class is not None):
                instance_errors.append(f"Invalid JavaScript Interface registration Evidence at message {index}")
                continue
            item = _observation("INTERFACE", "javascriptInterface", name, "OBSERVED", payload["method"], payload, message, ref,
                                interface_event=event, interface_class=interface_class, interface_name=name)
            target_instance = instance_for(wid, aid)
            if target_instance is not None:
                target_instance["interfaces"].append(item)
        elif kind == "file_access_renderer_ready":
            process = payload.get("source_process") or {}
            identities = payload.get("hook_identities") or {}
            if (payload.get("fixture_id") != (validation.get("file_access_fixture") or {}).get("fixture_id")
                    or payload.get("execution_id") != execution_id
                    or payload.get("hook") != "chromium.renderer.CanaryAccess"
                    or type(process.get("pid")) is not int or process.get("pid") == target.get("pid")
                    or "sandboxed_process" not in str(process.get("name"))
                    or process.get("applications") != [target.get("package_name")]
                    or not payload.get("process_identity") or not identities):
                instance_errors.append(f"Invalid Renderer Hook installation Evidence at message {index}")
                continue
            installed.add("chromium.renderer.CanaryAccess")
            renderer_hooks.append({**payload, "evidence_ref": ref, "timestamp": wall.isoformat(), "message_index": index})
        elif kind in {"file_access_attempt", "file_access_native_observation", "file_access_callback",
                      "file_access_request_observation", "file_access_renderer_observation",
                      "file_access_renderer_bound",
                      "file_access_fixture_complete", "file_access_cleanup"}:
            if kind == "file_access_cleanup" and payload.get("webview_instance_id") is None:
                file_access_events.append({**payload, "evidence_ref": ref,
                                           "timestamp": wall.isoformat() if wall else None, "message_index": index})
                continue
            wid, aid = payload.get("webview_instance_id"), payload.get("activity_instance_id")
            anchor = webview_anchors.get((dispatch_id, wid, aid))
            mono = payload.get("event_monotonic_ms")
            fixture = validation.get("file_access_fixture") or {}
            hook = payload.get("hook")
            native_hook_valid = (
                kind != "file_access_native_observation"
                or hook == "java.io.FileInputStream" and hook in installed
            )
            renderer_hook_valid = (
                kind not in {"file_access_renderer_observation", "file_access_renderer_bound"}
                or hook == "chromium.renderer.CanaryAccess" and hook in installed
            )
            request_hook_valid = (
                kind != "file_access_request_observation"
                or "WebViewClient.shouldInterceptRequest" in installed
            )
            valid = (
                (kind == "file_access_cleanup" or target_receipt(payload, index, wall)) and anchor is not None
                and type(mono) is int and mono > anchor["mono"] and index > anchor["index"]
                and wall is not None and wall >= anchor["wall"]
                and payload.get("fixture_id") == fixture.get("fixture_id")
                and payload.get("scenario") == fixture.get("scenario")
                and payload.get("access_type") in {"FILE", "CONTENT"}
                and (kind != "file_access_attempt" or "WebView.evaluateJavascript" in installed)
                and (kind != "file_access_callback" or "WebView.evaluateJavascript" in installed)
                and native_hook_valid
                and renderer_hook_valid and request_hook_valid
                and isinstance(payload.get("request_id"), str) and payload["request_id"]
                and isinstance(payload.get("canary_id"), str) and payload["canary_id"]
            )
            if not valid:
                instance_errors.append(f"Invalid File Access Fixture Evidence at message {index}")
                continue
            target_instance = instance_for(wid, aid)
            if target_instance is None:
                continue
            file_access_events.append({
                **payload, "evidence_ref": ref, "timestamp": wall.isoformat(), "message_index": index,
            })
        elif kind == "file_access_unsupported":
            fixture = validation.get("file_access_fixture") or {}
            if (payload.get("fixture_id") != fixture.get("fixture_id")
                    or payload.get("scenario") != fixture.get("scenario")
                    or payload.get("support_status") != "UNSUPPORTED"):
                instance_errors.append(f"Invalid File Access Unsupported Evidence at message {index}")
                continue
            file_access_unsupported.append({**payload, "evidence_ref": ref, "timestamp": wall.isoformat() if wall else None,
                                            "message_index": index})
        elif kind == "file_access_error":
            fixture = validation.get("file_access_fixture") or {}
            if payload.get("fixture_id") != fixture.get("fixture_id") or not isinstance(payload.get("detail"), str):
                instance_errors.append(f"Invalid File Access Fixture Error at message {index}")
                continue
            file_access_errors.append({
                **payload, "evidence_ref": ref, "timestamp": wall.isoformat() if wall else None,
                "message_index": index,
            })
    raw_valid = not instance_errors
    checks["raw_posture_message_valid"] = raw_valid
    checks["raw_dispatch_evidence_valid"] = bool(
        dispatch_boundary is not None and intent_sent_boundary is not None and runtime_complete_boundary is not None
        and dispatch_boundary["index"] < intent_sent_boundary["index"] < runtime_complete_boundary["index"]
    )
    checks["raw_activity_received_valid"] = bool(receipts)
    if validation.get("file_access_fixture") is not None:
        checks["file_access_fixture_completed_without_error"] = bool(
            not file_access_errors and (file_access_unsupported or any(
                item["type"] == "file_access_fixture_complete" for item in file_access_events))
        )
    identity = {
        "task_id": task_document["task"]["task_id"], "validation_id": validation["validation_id"],
        "execution_id": evidence.get("execution_id"),
        "device_id": target["device_serial"], "package_name": target["package_name"],
        "apk_sha256": intent["apk_sha256"], "session_id": validation["session_id"],
        "candidate_id": validation["candidate_id"], "plan_id": validation["validation_plan_id"],
        "dispatch_id": dispatch_id, "script_artifact_id": artifact["artifact_id"],
        "script_hash": artifact["script_hash"],
    }
    identity_errors = verified_identity_errors(identity)
    checks["verified_identity_complete"] = not identity_errors
    if identity_errors:
        instance_errors.extend(identity_errors)
    execution_context = {
        "execution_id": evidence.get("execution_id"), "task_id": evidence.get("task_id"),
        "script_id": evidence.get("script_id"), "script_artifact_id": artifact.get("artifact_id"),
        "script_hash": evidence.get("script_hash"), "device_id": evidence.get("device_serial"),
        "package_name": evidence.get("package_name"), "apk_sha256": intent.get("apk_sha256"),
        "process_identity": evidence.get("process_identity"),
        "pid": evidence.get("pid"),
        "session_id": evidence.get("session_id"), "dispatch_id": dispatch_id,
        "activity_class": intent.get("component"),
        "evidence_capabilities": evidence.get("capabilities") or [],
        "runtime_capabilities": [item.value for item in validation.get("allowed_capabilities", [])]
            if validation.get("allowed_capabilities") and hasattr(validation.get("allowed_capabilities")[0], "value")
            else validation.get("allowed_capabilities") or [],
        "authorization_level": (validation.get("authorization") or {}).get("level"),
        "approval_provenance": (validation.get("authorization") or {}).get("approval_provenance"),
        "file_access_fixture": validation.get("file_access_fixture"),
    }
    activity_bindings = [
        {"dispatch_id": key[0], "activity_instance_id": key[1], "activity_class": intent.get("component"),
         "lifecycle": value.get("lifecycle"), "received_monotonic_time": value.get("mono")}
        for key, value in receipts.items()
    ]
    all_observations = [item for value in instances.values() for key in ("properties", "interfaces", "navigations") for item in value[key]]
    if debugging is not None:
        all_observations.append(debugging)
    return {
        "identity": identity, "instances": list(instances.values()), "debugging": debugging,
        "checks": checks, "chain_complete": all(checks.values()), "limitations": instance_errors,
        "evidence_refs": [item.evidence_ref for item in all_observations],
        "installed_hooks": sorted(installed), "execution_context": execution_context,
        "activity_bindings": activity_bindings,
        "file_access_events": file_access_events,
        "file_access_errors": file_access_errors,
        "file_access_unsupported": file_access_unsupported,
        "renderer_hooks": renderer_hooks,
        "validated_at": datetime.now(timezone.utc),
        "files": {name: _file(path) for name, path in {
            "validation": validation_path, "task_result": task_path, "script_evidence": evidence_path,
            "registered_source": source_path, "execution_source": execution_path,
        }.items()},
    }
