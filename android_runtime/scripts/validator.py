"""JavaScript syntax and explicit Phase 2 policy validation.

Static checks are deliberately conservative and are NOT a sandbox. Frida
compile-time validation is still required immediately before load.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

from ..errors import sanitize_text
from .models import (
    FridaScriptContract,
    ScriptCapability,
    ScriptCheck,
    ScriptValidationResult,
)


@dataclass(frozen=True)
class _ForbiddenPattern:
    name: str
    pattern: re.Pattern[str]
    message: str


class ScriptPolicy:
    """Default-deny high-risk patterns; labels alone never grant privileges."""

    _FORBIDDEN = (
        _ForbiddenPattern("MODULE_LOADING", re.compile(r"\brequire\s*\("), "External module loading is not allowed"),
        _ForbiddenPattern("DYNAMIC_CODE", re.compile(r"\b(?:eval|Function)\s*\("), "Dynamic code generation is not allowed"),
        _ForbiddenPattern("ARBITRARY_NATIVE_CALL", re.compile(r"\b(?:NativeFunction|SystemFunction|NativeCallback)\s*\("), "Arbitrary native calls/callbacks are not allowed; use observation-only Interceptor hooks"),
        _ForbiddenPattern("INTERCEPTOR_MUTATION", re.compile(r"\bInterceptor\.(?:replace|revert|detachAll|flush)\s*\("), "Interceptor replacement/revert/global detach operations are not allowed"),
        _ForbiddenPattern("MEMORY_WRITE", re.compile(r"\bMemory\.(?:write\w*|patchCode|protect|alloc|dup)\s*\("), "Memory writes/protection changes/code patching are not allowed"),
        _ForbiddenPattern("FILE_OR_STREAM_IO", re.compile(r"\b(?:File|IOStream|InputStream|OutputStream)\s*\("), "File and arbitrary stream operations are not allowed"),
        _ForbiddenPattern("NETWORK_IO", re.compile(r"\b(?:Socket|WebSocket|HttpClient)\s*(?:\.|\()"), "Network operations are not allowed"),
        _ForbiddenPattern("PROCESS_CONTROL", re.compile(r"\bProcess\.(?:kill|exit)\s*\("), "Process termination is not allowed"),
        _ForbiddenPattern("LOADER_CONTROL", re.compile(r"\b(?:ptrace|dlopen|dlsym|dlclose)\s*\("), "Dynamic loader/process-control operations are not allowed"),
        _ForbiddenPattern("STALKER", re.compile(r"\bStalker\."), "Stalker instrumentation is outside the Phase 2 observation-only policy"),
        _ForbiddenPattern("UNBOUNDED_LOOP", re.compile(r"\bwhile\s*\(\s*true\s*\)|\bfor\s*\(\s*;\s*;\s*\)"), "Explicitly unbounded JavaScript loops are not allowed"),
    )

    def validate(self, contract: FridaScriptContract) -> list[ScriptCheck]:
        checks: list[ScriptCheck] = []
        for forbidden in self._FORBIDDEN:
            if forbidden.pattern.search(contract.source):
                checks.append(ScriptCheck(
                    name=forbidden.name,
                    status="FAIL",
                    message=forbidden.message,
                ))
        if not any(check.status == "FAIL" for check in checks):
            checks.append(ScriptCheck(
                name="EXPLICIT_POLICY",
                status="PASS",
                message="No prohibited device/file/network/process-control pattern was detected; this is not a sandbox guarantee",
            ))
        capabilities = set(contract.capabilities)
        requirements = (
            ("JAVA_HOOK", re.compile(r"\bJava\."), ScriptCapability.JAVA_HOOK),
            ("NATIVE_HOOK", re.compile(r"\b(?:Interceptor|Module)\."), ScriptCapability.NATIVE_HOOK),
            ("STACK_TRACE", re.compile(r"\bThread\.backtrace\s*\("), ScriptCapability.STACK_TRACE),
            ("MEMORY_INSPECTION", re.compile(r"(?:\bMemory\.read\w*|\.\s*read(?:ByteArray|Utf8String|Utf16String|CString|U8|U16|U32|U64|Pointer))\s*\("), ScriptCapability.MEMORY_INSPECTION),
        )
        for name, pattern, required in requirements:
            if pattern.search(contract.source) and required not in capabilities:
                checks.append(ScriptCheck(
                    name=f"UNDECLARED_{name}",
                    status="FAIL",
                    message=f"Source appears to use {name}; declare that capability for authorization and audit",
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
