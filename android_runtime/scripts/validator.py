"""JavaScript syntax and capability-audit validation.

Frida compile-time validation, runtime limits, lifecycle monitoring, and durable
Evidence remain mandatory. These checks are not a sandbox.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from ..errors import sanitize_text
from .models import (
    FridaScriptContract,
    ScriptCapability,
    ScriptCheck,
    ScriptValidationResult,
)


class ScriptPolicy:
    """Audit capability use; do not reject legitimate Frida testing APIs by pattern."""

    def validate(self, contract: FridaScriptContract) -> list[ScriptCheck]:
        checks: list[ScriptCheck] = []
        checks.append(ScriptCheck(
            name="EXPLICIT_POLICY",
            status="PASS",
            message="Dynamic Frida testing APIs are not source-restricted; Frida compilation, runtime limits, and Evidence remain mandatory",
        ))
        capabilities = set(contract.capabilities)
        requirements = (
            ("JAVA_HOOK", re.compile(r"\bJava\."), ScriptCapability.JAVA_HOOK),
            ("NATIVE_HOOK", re.compile(r"\b(?:Interceptor|Module|Stalker)\.|\b(?:new\s+)?(?:NativeFunction|SystemFunction|NativeCallback)\s*\("), ScriptCapability.NATIVE_HOOK),
            ("STACK_TRACE", re.compile(r"\bThread\.backtrace\s*\("), ScriptCapability.STACK_TRACE),
            ("MEMORY_INSPECTION", re.compile(r"(?:\bMemory\.(?:read|write)\w*|\bMemory\.(?:alloc|protect|patchCode|dup)|\.\s*read(?:ByteArray|Utf8String|Utf16String|CString|U8|U16|U32|U64|Pointer))\s*\("), ScriptCapability.MEMORY_INSPECTION),
        )
        for name, pattern, required in requirements:
            if pattern.search(contract.source) and required not in capabilities:
                checks.append(ScriptCheck(
                    name=f"UNDECLARED_{name}",
                    status="WARN",
                    message=f"Source appears to use {name}; capability declaration is audit metadata and does not block execution",
                ))
        checks.append(ScriptCheck(
            name="CAPABILITY_LABELS",
            status="WARN",
            message="Declared capabilities support authorization and audit only; they do not constrain actual Frida JavaScript privileges",
        ))
        return checks


class ScriptValidator:
    def __init__(self, policy: ScriptPolicy | None = None, node_executable: str = "node") -> None:
        self.policy = policy or ScriptPolicy()
        self.node_executable = node_executable

    def validate(self, contract: FridaScriptContract) -> ScriptValidationResult:
        checks: list[ScriptCheck] = []
        if not contract.source.strip():
            checks.append(ScriptCheck(name="NON_EMPTY_SOURCE", status="FAIL", message="Script source is blank"))
        if len(contract.source.encode("utf-8")) > 131_072:
            checks.append(ScriptCheck(name="SOURCE_SIZE", status="FAIL", message="Script source exceeds 128 KiB"))
        syntax_method = "FRIDA_COMPILE_ONLY"
        node = shutil.which(self.node_executable)
        if node:
            try:
                result = subprocess.run(
                    [node, "--check", "-"],
                    input=contract.source,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    check=False,
                    shell=False,
                )
                if result.returncode == 0:
                    syntax_method = "NODE_AND_FRIDA_COMPILE"
                    checks.append(ScriptCheck(name="JAVASCRIPT_SYNTAX", status="PASS", message="Node.js syntax check passed; Frida compile is still required"))
                else:
                    checks.append(ScriptCheck(
                        name="JAVASCRIPT_SYNTAX",
                        status="FAIL",
                        message=sanitize_text(result.stderr or result.stdout, limit=1000),
                    ))
            except (OSError, subprocess.TimeoutExpired) as exc:
                checks.append(ScriptCheck(
                    name="JAVASCRIPT_SYNTAX",
                    status="FAIL",
                    message=f"JavaScript parser failed: {sanitize_text(exc)}",
                ))
        else:
            checks.append(ScriptCheck(
                name="JAVASCRIPT_SYNTAX",
                status="WARN",
                message="Node.js is unavailable; syntax will be checked only by Frida compilation",
            ))
        checks.extend(self.policy.validate(contract))
        checks.append(ScriptCheck(
            name="RESOURCE_ISOLATION",
            status="WARN",
            message="CPU and memory isolation cannot be guaranteed; timeout/output limits do not prove resource containment",
        ))
        accepted = not any(check.status == "FAIL" for check in checks)
        return ScriptValidationResult(
            accepted=accepted,
            syntax_method=syntax_method,
            checks=checks,
        )
