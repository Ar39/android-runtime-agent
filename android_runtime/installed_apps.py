"""Installed-application discovery backed only by the selected Android device.

Package Manager rows are declaration evidence.  They are never relabelled as
runtime observations.  The APK identity is read from the installed base APK,
not from a local build or a caller-supplied digest.
"""

from __future__ import annotations

from datetime import datetime
import hashlib
import re
from typing import Literal

from pydantic import Field, field_validator

from .adapters.adb_adapter import ADBAdapter
from .errors import RuntimeEngineError, conflict, not_found
from .intents.discovery import parse_package_dump
from .intents.models import IntentComponent, IntentComponentType, IntentDiscoveryResult
from .models import ContractModel, DeviceInfo, ProcessInfo, utc_now
from .validation import validate_package_name, validate_serial

DEFAULT_INSECURESHOP_PACKAGE = "com.insecureshop"


class InstalledTargetBinding(ContractModel):
    device_serial: str
    package_name: str
    apk_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)


class InstalledAppTarget(ContractModel):
    status: Literal["READY", "BLOCKED", "INSUFFICIENT_EVIDENCE"]
    package_name: str
    device_serial: str
    android_version: str | None = None
    android_sdk: int | None = Field(default=None, ge=1)
    version_name: str | None = None
    version_code: int | None = Field(default=None, ge=0)
    min_sdk: int | None = Field(default=None, ge=1)
    target_sdk: int | None = Field(default=None, ge=1)
    apk_path: str | None = None
    apk_paths: list[str] = Field(default_factory=list, max_length=128)
    apk_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    launchable_activities: list[str] = Field(default_factory=list, max_length=256)
    declared_activities: list[IntentComponent] = Field(default_factory=list, max_length=1024)
    requested_permissions: list[str] = Field(default_factory=list, max_length=512)
    declared_permissions: list[str] = Field(default_factory=list, max_length=256)
    processes: list[ProcessInfo] = Field(default_factory=list, max_length=128)
    discovery: IntentDiscoveryResult | None = None
    target_binding: InstalledTargetBinding | None = None
    discovery_timestamp: datetime = Field(default_factory=utc_now)
    manifest_evidence_ref: str | None = None
    target_evidence_ref: str | None = None
    package_manager_dump_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    limitations: list[str] = Field(default_factory=list, max_length=64)
    blocked_reasons: list[str] = Field(default_factory=list, max_length=32)
    source: Literal["DEVICE_PREFLIGHT"] = "DEVICE_PREFLIGHT"

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)


def _package_block(package_name: str, dump: str) -> str:
    marker = f"Package [{package_name}]"
    start = dump.find(marker)
    if start < 0:
        return ""
    next_package = dump.find("\n  Package [", start + len(marker))
    compiler = dump.find("\nCompiler stats:", start + len(marker))
    ends = [value for value in (next_package, compiler) if value >= 0]
    return dump[start:min(ends)] if ends else dump[start:]


def parse_installed_package_metadata(package_name: str, dump: str) -> dict:
    """Extract PM-owned package facts; missing values remain unknown."""
    block = _package_block(package_name, dump)
    version_name = re.search(r"^\s*versionName=(.*)$", block, re.MULTILINE)
    version_code = re.search(r"^\s*versionCode=(\d+)(?:\s|$)", block, re.MULTILINE)
    min_sdk = re.search(r"(?:^|\s)(?:minSdk|sdkVersion)=\'?(\d+)\'?", block, re.MULTILINE)
    target_sdk = re.search(r"(?:^|\s)(?:targetSdk|targetSdkVersion)=\'?(\d+)\'?", block, re.MULTILINE)
    requested: list[str] = []
    declared: list[str] = []
    section = None
    for line in block.splitlines():
        stripped = line.strip()
        if stripped in {"requested permissions:", "declared permissions:", "install permissions:", "runtime permissions:"}:
            section = stripped
            continue
        if stripped.endswith(":") and not stripped.startswith("android.permission"):
            if section and stripped not in {"requested permissions:", "declared permissions:"}:
                section = None
        permission = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.]*)(?::\s*granted=(?:true|false))?", stripped)
        if permission and section == "requested permissions:":
            requested.append(permission.group(1))
        elif permission and section == "declared permissions:":
            declared.append(permission.group(1))
    declared_block = block.split("declared permissions:", 1)[1].split("requested permissions:", 1)[0] if "declared permissions:" in block and "requested permissions:" in block else ""
    declared.extend(re.findall(r"^\s*([A-Za-z_][A-Za-z0-9_.]*):\s+prot=", declared_block, re.MULTILINE))
    return {
        "version_name": version_name.group(1).strip() or None if version_name else None,
        "version_code": int(version_code.group(1)) if version_code else None,
        "min_sdk": int(min_sdk.group(1)) if min_sdk else None,
        "target_sdk": int(target_sdk.group(1)) if target_sdk else None,
        "requested_permissions": sorted(set(requested)),
        "declared_permissions": sorted(set(declared)),
    }


def launchable_activities(discovery: IntentDiscoveryResult) -> list[str]:
    result: list[str] = []
    for component in discovery.components:
        if component.component_type != IntentComponentType.ACTIVITY:
            continue
        if any(
            "android.intent.action.MAIN" in item.actions
            and "android.intent.category.LAUNCHER" in item.categories
            for item in component.intent_filters
        ):
            result.append(component.component_name)
    return sorted(set(result))


def discover_installed_app(adb: ADBAdapter, serial: str, package_name: str = DEFAULT_INSECURESHOP_PACKAGE) -> InstalledAppTarget:
    serial = validate_serial(serial)
    package_name = validate_package_name(package_name)
    timestamp = utc_now()
    device: DeviceInfo = adb.get_device_info(serial)
    if device.state != "device":
        raise conflict("DEVICE_NOT_READY", "The selected Android device is not ready", {"device_serial": serial, "state": device.state})
    installed = package_name in adb.list_installed_packages(serial)
    if not installed:
        raise not_found(
            "INSTALLED_APP_NOT_FOUND",
            f"{package_name} is not installed; install a trusted local APK explicitly, then rerun discovery",
            {"device_serial": serial, "package_name": package_name, "status": "BLOCKED"},
        )
    identity = adb.installed_apk_identity(serial, package_name)
    if len(identity["paths"]) != 1:
        raise conflict(
            "UNSUPPORTED_TARGET_PACKAGE_LAYOUT",
            "Only a single installed APK path is supported; split APK discovery is BLOCKED",
            {"package_name": package_name, "apk_path_count": len(identity["paths"]), "status": "BLOCKED"},
        )
    dump = adb.dump_package(serial, package_name)
    discovery = parse_package_dump(package_name, dump)
    metadata = parse_installed_package_metadata(package_name, dump)
    if metadata["min_sdk"] is not None and (device.sdk is None or device.sdk < metadata["min_sdk"]):
        raise conflict(
            "INSTALLED_APP_ANDROID_INCOMPATIBLE",
            "The device Android SDK is unavailable or below the installed APK minSdk",
            {"device_serial": serial, "android_sdk": device.sdk, "min_sdk": metadata["min_sdk"]},
        )
    processes = [
        item for item in adb.list_running_processes_with_uid(serial)
        if item.name == package_name or item.name.startswith(package_name + ":")
    ]
    dump_hash = hashlib.sha256(dump.encode("utf-8")).hexdigest()
    limitations = list(discovery.limitations)
    if not launchable_activities(discovery):
        limitations.append("No MAIN/LAUNCHER Activity was found in Package Manager evidence")
    if not processes:
        limitations.append("The application is not currently running; Active Validation remains BLOCKED until the operator starts it")
    if metadata["version_name"] is None or metadata["version_code"] is None:
        limitations.append("Package version fields are UNKNOWN in the available Package Manager evidence")
    binding = InstalledTargetBinding(
        device_serial=serial,
        package_name=package_name,
        apk_sha256=identity["sha256"],
    )
    return InstalledAppTarget(
        status="READY",
        package_name=package_name,
        device_serial=serial,
        android_version=device.android_version,
        android_sdk=device.sdk,
        apk_path=identity["path"],
        apk_paths=identity["paths"],
        apk_sha256=identity["sha256"],
        launchable_activities=launchable_activities(discovery),
        declared_activities=[item for item in discovery.components if item.component_type == IntentComponentType.ACTIVITY],
        processes=processes,
        discovery=discovery,
        discovery_timestamp=timestamp,
        target_binding=binding,
        manifest_evidence_ref=f"pm://{serial}/{package_name}/manifest/{dump_hash}",
        target_evidence_ref=f"installed-app://{serial}/{package_name}/{identity['sha256']}",
        package_manager_dump_sha256=dump_hash,
        limitations=limitations,
        **metadata,
    )


def require_current_target(adb: ADBAdapter, binding: InstalledTargetBinding) -> None:
    """Revalidate Device + Package + actual installed base APK before active use."""
    current = adb.installed_apk_identity(binding.device_serial, binding.package_name)
    if current["sha256"] != binding.apk_sha256:
        raise conflict(
            "ACTIVE_APK_HASH_MISMATCH",
            "Installed APK identity changed; previous Candidates, Plans and Approvals must not execute",
            {"device_serial": binding.device_serial, "package_name": binding.package_name},
        )
