from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from android_runtime.intents.discovery import parse_package_dump
from android_runtime.intents.models import IntentComponentType, IntentSurfaceDiscoveryParameters, RouteVerificationStatus

PROJECT = Path(__file__).resolve().parents[2]
REAL_DUMP = (PROJECT / "tests/fixtures/package_dump_nexuslauncher.txt").read_text()
DISCOVERY_SCHEMA = json.loads((PROJECT / "contracts/intent_discovery.schema.json").read_text())

CUSTOM_DUMP = '''Activity Resolver Table:
  Schemes:
      https:
        abc com.example.app/.DeepActivity filter 111 permission com.example.permission.OPEN
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
          Category: "android.intent.category.BROWSABLE"
          Scheme: "https"
          Host: "example.test"
          Port: "443"
          PathPrefix: "/open"
          StaticType: "text/html"
          AutoVerify: true
  Non-Data Actions:
      android.intent.action.VIEW:
        abc com.example.app/.DeepActivity filter 111
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
Service Resolver Table:
  Non-Data Actions:
      android.intent.action.BIND:
        def com.example.app/.BoundService filter 222 permission android.permission.BIND_JOB_SERVICE
          Action: "android.intent.action.BIND"
Receiver Resolver Table:
Provider Resolver Table:
  Non-Data Actions:
      android.content.action.SEARCH:
        eee com.example.app/.Provider filter 333
          Action: "android.content.action.SEARCH"
Packages:
  Package [com.example.app]:
    declared permissions:
      com.example.permission.OPEN: prot=signature, INSTALLED
    activities:
      com.example.app/.DeepActivity
      com.example.app/androidx.slice.compat.SlicePermissionActivity
      com.other.app/.NotTarget
    services:
      com.example.app/.BoundService
    providers:
      com.example.app/.Provider
Compiler stats:
  [com.example.app]
    base.apk - 1
'''

PERMISSION_CONFLICT_DUMP = '''Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.VIEW:
        abc com.example.app/.DeepActivity filter 111 permission com.example.permission.ONE
          Action: "android.intent.action.VIEW"
        def com.example.app/.DeepActivity filter 222 permission com.example.permission.TWO
          Action: "android.intent.action.VIEW"
Receiver Resolver Table:
Service Resolver Table:
Packages:
  Package [com.example.app]:
    activities:
      com.example.app/.DeepActivity
Compiler stats:
  [com.example.app]
    base.apk - 1
'''


def test_real_package_dump_is_deduplicated_and_does_not_infer_exported():
    result = parse_package_dump("com.google.android.apps.nexuslauncher", REAL_DUMP)
    assert result.discovered_component_count == 19
    assert len(result.components) == 19
    assert result.discovered_route_count == 1
    assert all(component.exported is None for component in result.components)
    assert all(component.verification_status == RouteVerificationStatus.RUNTIME_UNVERIFIED for component in result.components)
    assert all(component.component_type != "PROVIDER" for component in result.components)
    app_launch = next(item for item in result.components if item.component_name.endswith("AppLaunchActivity"))
    assert len(app_launch.intent_filters) == 1
    assert app_launch.intent_filters[0].schemes == ["content"]
    service = next(item for item in result.components if item.component_name.endswith("TouchInteractionService"))
    assert service.required_permission == "android.permission.STATUS_BAR_SERVICE"
    assert service.permission_protection_level is None
    assert result.deep_links[0].verification_status == RouteVerificationStatus.RUNTIME_UNVERIFIED
    assert result.runtime_verified is False
    jsonschema.Draft202012Validator(DISCOVERY_SCHEMA).validate(result.model_dump(mode="json"))


def test_deep_link_metadata_is_preserved_and_duplicate_filter_rows_merge():
    result = parse_package_dump("com.example.app", CUSTOM_DUMP)
    assert result.discovered_component_count == 3
    assert result.discovered_route_count == 1
    deep = next(item for item in result.components if item.component_name.endswith("DeepActivity"))
    assert len(deep.intent_filters) == 1
    assert deep.required_permission == "com.example.permission.OPEN"
    assert deep.permission_protection_level == "signature"
    route = result.deep_links[0]
    assert route.scheme == "https"
    assert route.host == "example.test"
    assert route.port == "443"
    assert route.path_prefix == "/open"
    assert route.mime_types == ["text/html"]
    assert route.auto_verify is True
    assert route.parameter_names == []
    assert not any(item.component_name.endswith("Provider") for item in result.components)
    assert not any(item.component_name.startswith("com.other") for item in result.components)


def test_discovery_type_filter_and_limits_are_explicit():
    result = parse_package_dump(
        "com.example.app",
        CUSTOM_DUMP,
        IntentSurfaceDiscoveryParameters(
            component_types=[IntentComponentType.ACTIVITY],
            include_deep_links=False,
            max_components=1,
        ),
    )
    assert result.discovered_component_count == 2
    assert len(result.components) == 1
    assert result.components_truncated == 1
    assert result.discovered_route_count == 0
    assert any("disabled" in item for item in result.limitations)
    assert any("truncated" in item for item in result.limitations)


def test_unknown_auto_verify_is_not_converted_to_false():
    result = parse_package_dump("com.example.app", CUSTOM_DUMP.replace("AutoVerify: true", "AutoVerify: unknown"))
    assert result.deep_links[0].auto_verify is None


def test_conflicting_filter_permissions_require_filter_level_evidence():
    result = parse_package_dump("com.example.app", PERMISSION_CONFLICT_DUMP)
    component = result.components[0]
    assert component.required_permission is None
    assert {item.required_permission for item in component.intent_filters} == {
        "com.example.permission.ONE",
        "com.example.permission.TWO",
    }
    assert any("different permissions" in item for item in result.limitations)
