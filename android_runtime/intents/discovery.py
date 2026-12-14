"""Tolerant Package Manager discovery for the explicitly selected package."""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from dataclasses import dataclass, field

from ..errors import RuntimeEngineError, not_found
from ..validation import validate_package_name
from ..webview.models import FindingConfidence
from .models import (
    DeepLinkRoute,
    IntentComponent,
    IntentComponentType,
    IntentDiscoveryResult,
    IntentDiscoverySource,
    IntentFilter,
    IntentSurfaceDiscoveryParameters,
    component_identifier,
    normalize_component_name,
    route_identifier,
)

_RESOLVER_HEADER_RE = re.compile(r"^\s*(Activity|Service|Receiver) Resolver Table:\s*$")
_INVENTORY_HEADER_RE = re.compile(r"^\s{4}(activities|services|receivers):\s*$")
_RESOLVER_ENTRY_RE = re.compile(
    r"^\s+[0-9a-fA-F]+\s+(\S+/\S+)\s+filter\s+([0-9a-fA-F]+)(?:\s+(.*))?$"
)
_INVENTORY_ENTRY_RE = re.compile(r"^\s{6}(\S+/\S+)\s*$")
_FILTER_FIELD_RE = re.compile(
    r"^\s+(Action|Category|Scheme|Host|Port|Path|PathPrefix|PathPattern|Type|MimeType|StaticType|AutoVerify|Authority):\s*(.*)$"
)
_PERMISSION_RE = re.compile(r"(?:^|\s)permission\s+([A-Za-z_][A-Za-z0-9_.]*)")
_PROTECTION_RE = re.compile(r"protectionLevel=([A-Za-z_|]+)")
_DECLARED_PERMISSION_RE = re.compile(r"^\s+([A-Za-z_][A-Za-z0-9_.]*):\s+prot=([A-Za-z_|]+),", re.MULTILINE)

_DUMP_TIMEOUT_MARKERS = (
    "timeout while dumping",
    "timed out",
    "timeout",
    "read timeout",
    "write timeout",
    "dump timeout",
    "deadline exceeded",
)
_DUMP_PERMISSION_MARKERS = (
    "permission denied",
    "permission denial",
    "securityexception",
    "security exception",
    "access denied",
    "not permitted",
    "operation not permitted",
    "not allowed",
    "requires permission",
    "requires root",
    "has no permission",
)
_DUMP_UNSUPPORTED_MARKERS = (
    "unknown option",
    "unknown argument",
    "unexpected argument",
    "invalid option",
    "invalid argument",
    "unrecognized option",
    "no such option",
    "unknown flag",
    "unknown command",
    "command not found",
    "not supported",
    "unsupported option",
    "unsupported command",
    "too many arguments",
    "missing argument",
    "usage:",
)
_DUMP_INCOMPLETE_MARKERS = (
    "output truncated",
    "truncated",
    "failed to dump",
    "could not dump",
    "broken pipe",
    "connection reset",
    "transaction failed",
    "service is not available",
    "service not available",
    "service is unavailable",
    "no such service",
    "couldn't find service",
    "could not find service",
    "read error",
    "fatal",
    "failed",
    "error",
)
_REQUIRED_DUMP_SECTIONS = (
    "Activity Resolver Table:",
    "Packages:",
)
# Android 13 omits empty Receiver/Service resolver tables for a package-scoped
# dump.  Complete package details plus the terminal compiler record establish
# completeness; omitted empty tables are not evidence of absent declarations.
_OPTIONAL_EMPTY_DUMP_SECTIONS = ("Receiver Resolver Table:", "Service Resolver Table:")


def _dump_error(code: str, message: str, package_name: str, device_serial: str | None, *, status: int = 502) -> RuntimeEngineError:
    context = {"package_name": package_name}
    if device_serial is not None:
        context["device_serial"] = device_serial
    return RuntimeEngineError(code, message, retryable=False, context=context, http_status=status)


def _matches_diagnostic_prefix(text: str, markers: tuple[str, ...]) -> bool:
    """Match a marker only at a diagnostic boundary, not inside prose."""
    boundaries = (" ", "\t", ":", ".", ",", ";", ")", "]")
    for marker in markers:
        if text == marker:
            return True
        if any(text.startswith(marker + boundary) for boundary in boundaries):
            return True
    return False


def _classify_dump_line(line: str) -> str | None:
    normalized = line.strip().casefold()
    if not normalized:
        return None
    # The prefix is optional. Severity prefixes are inspected for a more
    # specific diagnostic before falling back to a generic failure.
    if normalized.startswith("dumpsys:"):
        normalized = normalized.removeprefix("dumpsys:").strip()
    generic_failure = False
    for prefix in ("error:", "failed:", "fatal:"):
        if normalized.startswith(prefix):
            generic_failure = True
            normalized = normalized.removeprefix(prefix).strip()
            break
    if _matches_diagnostic_prefix(normalized, _DUMP_TIMEOUT_MARKERS + ("operation timed out", "operation timeout", "operation has timed out", "operation was timed out")):
        return "TIMEOUT"
    if _matches_diagnostic_prefix(normalized, _DUMP_PERMISSION_MARKERS):
        return "PERMISSION_DENIED"
    if any(
        re.search(r"\b" + re.escape(marker) + r"\b", normalized)
        for marker in ("has no permission", "requires permission", "requires root", "securityexception", "security exception", "access denied", "operation not permitted")
    ):
        return "PERMISSION_DENIED"
    if _matches_diagnostic_prefix(normalized, _DUMP_UNSUPPORTED_MARKERS):
        return "UNSUPPORTED"
    if re.search(r"(?:option|argument|command|flag|--[\w-]+)\b[^:]*\bnot supported\b", normalized):
        return "UNSUPPORTED"
    if _matches_diagnostic_prefix(normalized, _DUMP_INCOMPLETE_MARKERS):
        return "INCOMPLETE"
    if re.match(r"^service(?:\s+['\"]?[\w.-]+['\"]?)?(?:\s+is)?\s+(?:unavailable|not available|not found)\b", normalized):
        return "INCOMPLETE"
    if generic_failure:
        return "INCOMPLETE"
    return None


def validate_package_dump_diagnostics(package_name: str, text: str, *, device_serial: str | None = None) -> None:
    """Reject only recognized dump failures in stdout or stderr text."""
    for line in text.splitlines():
        category = _classify_dump_line(line)
        if category == "TIMEOUT":
            raise _dump_error("INTENT_PACKAGE_DUMP_TIMEOUT", "Package Manager reported a dump timeout; partial output is not accepted", package_name, device_serial)
        if category == "PERMISSION_DENIED":
            raise _dump_error("INTENT_PACKAGE_DUMP_PERMISSION_DENIED", "Package Manager dump access was denied; partial output is not accepted", package_name, device_serial, status=403)
        if category == "UNSUPPORTED":
            raise _dump_error("INTENT_PACKAGE_DUMP_UNSUPPORTED", "The device rejected Package Manager dump arguments; discovery is incomplete", package_name, device_serial, status=422)
        if category == "INCOMPLETE":
            raise _dump_error("INTENT_PACKAGE_DUMP_INCOMPLETE", "Package Manager reported an incomplete or failed dump", package_name, device_serial)


def validate_package_dump(package_name: str, text: str, *, device_serial: str | None = None) -> None:
    """Fail closed when Package Manager output is incomplete or unclassifiable.

    Android 13's complete shape includes the three resolver tables, package
    details, and a terminal compiler-stats section. Other versions that do not
    expose these anchors are reported as unknown rather than guessed complete.
    """
    try:
        package_name = validate_package_name(package_name)
    except ValueError as exc:
        raise _dump_error("INTENT_PACKAGE_INVALID", str(exc), package_name, device_serial, status=422) from exc
    if not text or not text.strip():
        raise _dump_error("INTENT_PACKAGE_DUMP_EMPTY", "Package Manager returned an empty package dump", package_name, device_serial)
    if "Unable to find package" in text:
        raise not_found(
            "INTENT_PACKAGE_NOT_FOUND",
            "The selected package is not installed on the authorized device",
            {"device_serial": device_serial, "package_name": package_name},
        )
    validate_package_dump_diagnostics(package_name, text, device_serial=device_serial)
    missing = [section for section in _REQUIRED_DUMP_SECTIONS if section not in text]
    package_header = f"Package [{package_name}]"
    if package_header not in text:
        missing.append(package_header)
    compiler_index = text.rfind("Compiler stats:")
    if compiler_index < 0:
        missing.append("Compiler stats:")
    if missing:
        raise _dump_error(
            "INTENT_PACKAGE_DUMP_COMPLETENESS_UNKNOWN",
            "Package dump completeness cannot be established for this Android output format; discovery is not marked complete",
            package_name,
            device_serial,
        )
    terminal = text[compiler_index:]
    last_line = next((line.strip() for line in reversed(terminal.splitlines()) if line.strip()), "")
    if last_line in {f"[{package_name}]", "Compiler stats:"}:
        raise _dump_error("INTENT_PACKAGE_DUMP_INCOMPLETE", "Package dump ends before the expected compiler-stats record", package_name, device_serial)
    if f"[{package_name}]" not in terminal:
        raise _dump_error("INTENT_PACKAGE_DUMP_COMPLETENESS_UNKNOWN", "The package-specific compiler-stats section is missing", package_name, device_serial)
    if last_line != "(No recorded stats)" and not re.search(r"\s+-\s+\d+\s*$", last_line):
        raise _dump_error("INTENT_PACKAGE_DUMP_INCOMPLETE", "Package dump ends before the expected compiler-stats record", package_name, device_serial)


_TYPE_BY_HEADER = {
    "Activity": IntentComponentType.ACTIVITY,
    "Service": IntentComponentType.SERVICE,
    "Receiver": IntentComponentType.BROADCAST_RECEIVER,
}
_TYPE_BY_INVENTORY = {
    "activities": IntentComponentType.ACTIVITY,
    "services": IntentComponentType.SERVICE,
    "receivers": IntentComponentType.BROADCAST_RECEIVER,
}
_FIELD_MAP = {
    "Action": "actions",
    "Category": "categories",
    "Scheme": "schemes",
    "Host": "hosts",
    "Port": "ports",
    "Path": "paths",
    "PathPrefix": "path_prefixes",
    "PathPattern": "path_patterns",
    "Type": "mime_types",
    "MimeType": "mime_types",
    "StaticType": "mime_types",
}
_LIST_FIELDS = set(_FIELD_MAP.values())


@dataclass
class _ResolverEntry:
    component_name: str
    component_type: IntentComponentType
    filter_id: str
    permission: str | None = None
    values: dict[str, list[str]] = field(default_factory=lambda: {key: [] for key in _LIST_FIELDS})
    auto_verify: bool | None = None
    exported: bool | None = None


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def _add_value(values: list[str], value: str) -> None:
    if value not in values:
        values.append(value)


def _permission_levels(text: str) -> dict[str, str]:
    levels: dict[str, str] = {}
    for match in _DECLARED_PERMISSION_RE.finditer(text):
        levels[match.group(1)] = match.group(2)
    for match in re.finditer(r"Permission \[([^\]]+)]([\s\S]{0,1200}?)" + _PROTECTION_RE.pattern, text):
        levels.setdefault(match.group(1), match.group(2))
    return levels


def _merge_filter(existing: IntentFilter, entry: _ResolverEntry, levels: dict[str, str]) -> IntentFilter:
    values = existing.model_dump()
    for name in _LIST_FIELDS:
        merged = list(values[name])
        for value in entry.values[name]:
            _add_value(merged, value)
        values[name] = merged
    permission = values.get("required_permission") or entry.permission
    values["required_permission"] = permission
    values["permission_protection_level"] = levels.get(permission) if permission else None
    if values.get("auto_verify") is None:
        values["auto_verify"] = entry.auto_verify
    elif entry.auto_verify is not None and values["auto_verify"] != entry.auto_verify:
        values["auto_verify"] = None
    return IntentFilter(**values)


def _new_filter(entry: _ResolverEntry, levels: dict[str, str]) -> IntentFilter:
    values = {
        "resolver_filter_id": entry.filter_id,
        "required_permission": entry.permission,
        "permission_protection_level": levels.get(entry.permission) if entry.permission else None,
        "auto_verify": entry.auto_verify,
    }
    values.update({name: list(entry.values[name]) for name in _LIST_FIELDS})
    return IntentFilter(**values)


def _route_variants(filter_value: IntentFilter) -> list[tuple[str | None, str | None, str | None]]:
    variants = [(path, None, None) for path in filter_value.paths]
    variants.extend((None, prefix, None) for prefix in filter_value.path_prefixes)
    variants.extend((None, None, pattern) for pattern in filter_value.path_patterns)
    return variants or [(None, None, None)]


def _routes_for_component(component: IntentComponent) -> list[DeepLinkRoute]:
    if component.component_type != IntentComponentType.ACTIVITY:
        return []
    routes: OrderedDict[str, DeepLinkRoute] = OrderedDict()
    for filter_value in component.intent_filters:
        for action in filter_value.actions or [None]:
            for raw_scheme in filter_value.schemes:
                scheme = raw_scheme.lower()
                for host in filter_value.hosts or [None]:
                    for port in filter_value.ports or [None]:
                        for path, prefix, pattern in _route_variants(filter_value):
                            route_id = route_identifier(
                                component.package_name,
                                component.component_name,
                                action,
                                filter_value.categories,
                                scheme,
                                host,
                                path,
                                prefix,
                                pattern,
                                port,
                                filter_value.mime_types,
                                filter_value.auto_verify,
                            )
                            if route_id in routes:
                                continue
                            routes[route_id] = DeepLinkRoute(
                                route_id=route_id,
                                component_id=component.component_id,
                                package_name=component.package_name,
                                component_name=component.component_name,
                                scheme=scheme,
                                host=host,
                                port=port,
                                path=path,
                                path_prefix=prefix,
                                path_pattern=pattern,
                                parameter_names=[],
                                intent_action=action,
                                categories=list(filter_value.categories),
                                mime_types=list(filter_value.mime_types),
                                auto_verify=filter_value.auto_verify,
                                discovery_source=IntentDiscoverySource.PACKAGE_MANAGER,
                                confidence=FindingConfidence.MEDIUM if host else FindingConfidence.LOW,
                            )
    return list(routes.values())


def parse_package_dump(
    package_name: str,
    text: str,
    parameters: IntentSurfaceDiscoveryParameters | None = None,
) -> IntentDiscoveryResult:
    """Parse declaration evidence without asserting runtime reachability or exported state."""
    validate_package_dump(package_name, text)
    parameters = parameters or IntentSurfaceDiscoveryParameters()
    selected_types = set(parameters.component_types) or set(_TYPE_BY_HEADER.values())
    levels = _permission_levels(text)
    entries: list[_ResolverEntry] = []
    inventories: list[tuple[IntentComponentType, str]] = []
    current_type: IntentComponentType | None = None
    current_entry: _ResolverEntry | None = None
    in_package_details = False
    skipped_rows = 0
    skipped_external_rows = 0

    for line in text.splitlines():
        stripped = line.strip()
        header = _RESOLVER_HEADER_RE.match(line)
        if header:
            current_type = _TYPE_BY_HEADER[header.group(1)]
            current_entry = None
            in_package_details = False
            continue
        if stripped == "Packages:":
            in_package_details = True
            current_type = None
            current_entry = None
            continue
        if stripped in {"Queries:", "Dexopt state:", "Compiler stats:"}:
            in_package_details = False
            current_type = None
            current_entry = None
            continue
        if stripped == "Permissions:":
            current_type = None
            current_entry = None
            continue
        if stripped.startswith(("Provider Resolver Table:", "Preferred Activities", "Registered ContentProviders", "ContentProvider Authorities", "Key Set Manager")):
            # Provider and preferred-activity rows are outside this phase and
            # must not be appended to the preceding receiver filter.
            current_type = None
            current_entry = None
            continue
        inventory_header = _INVENTORY_HEADER_RE.match(line)
        if in_package_details and inventory_header:
            current_type = _TYPE_BY_INVENTORY[inventory_header.group(1)]
            current_entry = None
            continue
        if in_package_details and stripped == "providers:":
            current_type = None
            current_entry = None
            continue
        entry_match = _RESOLVER_ENTRY_RE.match(line)
        if current_type is not None and entry_match:
            try:
                component_name = normalize_component_name(package_name, entry_match.group(1))
            except ValueError:
                if entry_match.group(1).split("/", 1)[0] != package_name:
                    skipped_external_rows += 1
                else:
                    skipped_rows += 1
                current_entry = None
                continue
            permission_match = _PERMISSION_RE.search(entry_match.group(3) or "")
            current_entry = _ResolverEntry(
                component_name=component_name,
                component_type=current_type,
                filter_id=entry_match.group(2),
                permission=permission_match.group(1) if permission_match else None,
                exported=(
                    True if re.search(r"(?:^|\s)exported=true(?:$|\s)", entry_match.group(3) or "") else
                    False if re.search(r"(?:^|\s)exported=false(?:$|\s)", entry_match.group(3) or "") else None
                ),
            )
            entries.append(current_entry)
            continue
        if in_package_details and current_type is not None:
            inventory_match = _INVENTORY_ENTRY_RE.match(line)
            if inventory_match:
                try:
                    inventories.append((current_type, normalize_component_name(package_name, inventory_match.group(1))))
                except ValueError:
                    if inventory_match.group(1).split("/", 1)[0] != package_name:
                        skipped_external_rows += 1
                    else:
                        skipped_rows += 1
                continue
        field_match = _FILTER_FIELD_RE.match(line)
        if current_entry is not None and field_match:
            name, raw_value = field_match.groups()
            value = _unquote(raw_value)
            if name == "AutoVerify":
                normalized = value.lower()
                current_entry.auto_verify = True if normalized == "true" else False if normalized == "false" else None
            elif name == "Authority":
                authority = re.fullmatch(r"\s*\"?([^\s\"]+?)\"?:\s*(-1|[0-9]{1,5})\s*", raw_value)
                if authority:
                    _add_value(current_entry.values["hosts"], authority.group(1))
                    if authority.group(2) != "-1":
                        _add_value(current_entry.values["ports"], authority.group(2))
            elif name in _FIELD_MAP:
                _add_value(current_entry.values[_FIELD_MAP[name]], value)
            continue
        if not stripped:
            current_entry = None

    components: OrderedDict[tuple[IntentComponentType, str], dict] = OrderedDict()

    def component_entry(component_type: IntentComponentType, name: str) -> dict:
        key = (component_type, name)
        if key not in components:
            components[key] = {
                "component_type": component_type,
                "component_name": name,
                "filters": OrderedDict(),
            }
        return components[key]

    for component_type, name in inventories:
        if component_type in selected_types:
            component_entry(component_type, name)
    for entry in entries:
        if entry.component_type not in selected_types:
            continue
        component = component_entry(entry.component_type, entry.component_name)
        filters = component["filters"]
        if entry.filter_id in filters:
            filters[entry.filter_id] = _merge_filter(filters[entry.filter_id], entry, levels)
        else:
            filters[entry.filter_id] = _new_filter(entry, levels)

    component_models: list[IntentComponent] = []
    routes: OrderedDict[str, DeepLinkRoute] = OrderedDict()
    permission_conflicts = 0
    exported_conflicts = 0
    exported_by_component: dict[tuple[IntentComponentType, str], set[bool]] = {}
    for entry in entries:
        if entry.exported is not None:
            exported_by_component.setdefault((entry.component_type, entry.component_name), set()).add(entry.exported)
    for (component_type, name), value in components.items():
        filters = list(value["filters"].values())
        permissions = {item.required_permission for item in filters if item.required_permission}
        if len(permissions) > 1:
            permission_conflicts += 1
        required_permission = next(iter(permissions)) if len(permissions) == 1 else None
        exported_values = exported_by_component.get((component_type, name), set())
        if len(exported_values) > 1:
            exported_conflicts += 1
        component = IntentComponent(
            component_id=component_identifier(package_name, name, component_type),
            package_name=package_name,
            component_name=name,
            component_type=component_type,
            exported=next(iter(exported_values)) if len(exported_values) == 1 else None,
            required_permission=required_permission,
            permission_protection_level=levels.get(required_permission) if required_permission else None,
            intent_filters=filters,
            discovery_source=IntentDiscoverySource.PACKAGE_MANAGER,
            confidence=FindingConfidence.MEDIUM,
        )
        component_models.append(component)
        if parameters.include_deep_links:
            for route in _routes_for_component(component):
                routes[route.route_id] = route

    component_models.sort(key=lambda item: (item.component_type.value, item.component_name))
    route_models = sorted(routes.values(), key=lambda item: item.route_id)
    discovered_components = len(component_models)
    discovered_routes = len(route_models)
    components_truncated = max(0, discovered_components - parameters.max_components)
    routes_truncated = max(0, discovered_routes - parameters.max_routes)
    component_models = component_models[: parameters.max_components]
    route_models = route_models[: parameters.max_routes]
    limitations = [
        "Package Manager rows are declaration evidence; exported state, runtime delivery and caller identity are not inferred",
        *(f"Package Manager omitted {section} empty resolver tables are not treated as proof of absent components"
          for section in _OPTIONAL_EMPTY_DUMP_SECTIONS if section not in text),
        "Null exported or permission values are unknown, not proof that no protection exists",
        "Deep Link routes remain runtime_unverified until a matching runtime Intent is observed",
    ]
    if skipped_external_rows:
        limitations.append(f"{skipped_external_rows} rows from other packages were ignored to preserve target isolation")
    if skipped_rows:
        limitations.append(f"{skipped_rows} resolver or inventory rows could not be parsed and were not guessed")
    if permission_conflicts:
        limitations.append(f"{permission_conflicts} components have different permissions across filters; component-level permission is null and filter-level evidence is required")
    if exported_conflicts:
        limitations.append(f"{exported_conflicts} components have conflicting exported declarations; exported state remains unknown")
    if not parameters.include_deep_links:
        limitations.append("Deep Link discovery was disabled by request")
    if components_truncated or routes_truncated:
        limitations.append("Discovery output was truncated to configured component/route limits")
    if not component_models:
        limitations.append("No matching components were found in the selected package; this does not prove absence of runtime entry points")
    return IntentDiscoveryResult(
        package_name=package_name,
        components=component_models,
        deep_links=route_models,
        discovered_component_count=discovered_components,
        discovered_route_count=discovered_routes,
        components_truncated=components_truncated,
        routes_truncated=routes_truncated,
        limitations=limitations,
        source_dump_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
    )
