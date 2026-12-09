from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.intents.models import (
    DeepLinkRoute,
    IntentComponent,
    IntentComponentType,
    IntentDiscoverySource,
    IntentFilter,
    IntentSurfaceDiscoveryParameters,
    RouteVerificationStatus,
    component_identifier,
    normalize_component_name,
    route_identifier,
)
from android_runtime.webview.models import FindingConfidence

PROJECT = Path(__file__).resolve().parents[2]
COMPONENT_SCHEMA = json.loads((PROJECT / "contracts/intent_component.schema.json").read_text())
ROUTE_SCHEMA = json.loads((PROJECT / "contracts/deep_link_route.schema.json").read_text())
PACKAGE = "com.example.app"


def component(**updates):
    values = {
        "component_id": component_identifier(PACKAGE, "androidx.slice.compat.SlicePermissionActivity", IntentComponentType.ACTIVITY),
        "package_name": PACKAGE,
        "component_name": "androidx.slice.compat.SlicePermissionActivity",
        "component_type": IntentComponentType.ACTIVITY,
        "exported": None,
        "required_permission": "com.example.permission.OPEN",
        "permission_protection_level": "signature",
        "intent_filters": [IntentFilter(
            resolver_filter_id="abc123",
            required_permission="com.example.permission.OPEN",
            permission_protection_level="signature",
            actions=["android.intent.action.VIEW"],
            categories=["android.intent.category.DEFAULT"],
            schemes=["https"],
            hosts=["example.test"],
            path_prefixes=["/open"],
            auto_verify=True,
        )],
        "discovery_source": IntentDiscoverySource.PACKAGE_MANAGER,
        "confidence": FindingConfidence.MEDIUM,
    }
    values.update(updates)
    return IntentComponent(**values)


def route(**updates):
    action = "android.intent.action.VIEW"
    categories = ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"]
    scheme = "https"
    host = "example.test"
    path = None
    prefix = "/open"
    pattern = None
    port = "443"
    mime_types = ["text/html"]
    auto_verify = True
    component_name = "com.example.app.DeepActivity"
    component_id = component_identifier(PACKAGE, component_name, IntentComponentType.ACTIVITY)
    route_id = route_identifier(
        PACKAGE, component_name, action, categories, scheme, host, path, prefix, pattern,
        port, mime_types, auto_verify,
    )
    values = {
        "route_id": route_id,
        "component_id": component_id,
        "package_name": PACKAGE,
        "component_name": component_name,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "path_prefix": prefix,
        "path_pattern": pattern,
        "parameter_names": ["id", "mode"],
        "intent_action": action,
        "categories": categories,
        "mime_types": mime_types,
        "auto_verify": auto_verify,
        "discovery_source": IntentDiscoverySource.PACKAGE_MANAGER,
        "confidence": FindingConfidence.MEDIUM,
        "verification_status": RouteVerificationStatus.RUNTIME_UNVERIFIED,
    }
    values.update(updates)
    values["route_id"] = route_identifier(
        values["package_name"],
        values["component_name"],
        values["intent_action"],
        values["categories"],
        values["scheme"],
        values["host"],
        values["path"],
        values["path_prefix"],
        values["path_pattern"],
        values["port"],
        values["mime_types"],
        values["auto_verify"],
    )
    return DeepLinkRoute(**values)


def test_component_contract_preserves_unknown_exported_and_external_java_package():
    item = component()
    assert item.exported is None
    assert item.component_name.startswith("androidx.")
    assert item.verification_status == RouteVerificationStatus.RUNTIME_UNVERIFIED
    jsonschema.Draft202012Validator(COMPONENT_SCHEMA).validate(item.model_dump(mode="json"))


def test_component_owner_is_distinct_from_java_package_and_cannot_cross_target():
    assert normalize_component_name(PACKAGE, "com.example.app/androidx.slice.compat.SlicePermissionActivity") == "androidx.slice.compat.SlicePermissionActivity"
    assert normalize_component_name(PACKAGE, "com.example.app/.MainActivity") == "com.example.app.MainActivity"
    with pytest.raises(ValueError):
        normalize_component_name(PACKAGE, "com.other.app/.MainActivity")


def test_component_id_and_route_id_are_validated():
    with pytest.raises(ValidationError):
        component(component_id="CMP_" + "0" * 24)
    payload = route().model_dump()
    payload["route_id"] = "DLR_" + "0" * 24
    with pytest.raises(ValidationError):
        DeepLinkRoute(**payload)


def test_deep_link_route_contract_preserves_uri_metadata_and_parameters():
    item = route()
    assert item.path_prefix == "/open"
    assert item.port == "443"
    assert item.mime_types == ["text/html"]
    assert item.auto_verify is True
    assert item.parameter_names == ["id", "mode"]
    jsonschema.Draft202012Validator(ROUTE_SCHEMA).validate(item.model_dump(mode="json"))


def test_route_identity_distinguishes_port_mime_and_auto_verify():
    assert route().route_id != route(port="8443").route_id
    assert route().route_id != route(mime_types=["application/json"]).route_id
    assert route().route_id != route(auto_verify=False).route_id


def test_route_rejects_duplicate_parameters_and_invalid_scheme():
    with pytest.raises(ValidationError):
        route(parameter_names=["id", "id"])
    with pytest.raises(ValidationError):
        route(scheme="1invalid")


def test_discovery_parameters_reject_duplicates_and_bad_limits():
    with pytest.raises(ValidationError):
        IntentSurfaceDiscoveryParameters(component_types=[IntentComponentType.ACTIVITY, IntentComponentType.ACTIVITY])
    with pytest.raises(ValidationError):
        IntentSurfaceDiscoveryParameters(max_components=0)
    with pytest.raises(ValidationError):
        IntentSurfaceDiscoveryParameters(max_routes=1025)


def test_intent_schema_exports_match_pydantic_models():
    assert {key: value for key, value in COMPONENT_SCHEMA.items() if key not in {"$schema", "$id"}} == IntentComponent.model_json_schema()
    assert {key: value for key, value in ROUTE_SCHEMA.items() if key not in {"$schema", "$id"}} == DeepLinkRoute.model_json_schema()
