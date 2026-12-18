"""Bound native Canary observation in a spawned Android WebView Renderer.

The producer is internal to an authorized controlled file-access Fixture.  It
does not accept caller source, paths or process selectors.  Spawn gating is used
only to install hooks before a sandboxed Renderer resumes; unrelated spawns are
immediately resumed without being attached.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from typing import Any, Callable
from urllib.parse import unquote, urlsplit

from .approval import canonical_json
from ..adapters.frida_adapter import FridaAdapter


def renderer_source(binding: dict, execution_id: str, process_identity: str, process_name: str, applications: list[str], pid: int) -> str:
    configuration = {
        "binding": binding,
        "execution_id": execution_id,
        "pid": pid,
        "process_identity": process_identity,
        "process_name": process_name,
        "applications": applications,
    }
    return "'use strict';\nconst configuration = " + canonical_json(configuration) + ";\n" + r"""
const binding = configuration.binding;
const executionId = configuration.execution_id;
const processIdentity = configuration.process_identity;
let request = null;
let observed = false;
const hooks = {};
const clockGettimeAddress = Module.findGlobalExportByName('clock_gettime');
const clockGettime = clockGettimeAddress === null ? null : new NativeFunction(clockGettimeAddress, 'int', ['int', 'pointer']);
function monotonicNow() {
  if (clockGettime === null) return 0;
  const value = Memory.alloc(16);
  if (clockGettime(1, value) !== 0) return 0;
  const seconds = value.readS64().toNumber();
  const nanos = value.add(8).readS64().toNumber();
  return seconds * 1000 + Math.floor(nanos / 1000000);
}
function sourceProcess() {
  return {pid:Process.id, name:configuration.process_name, arch:Process.arch, platform:Process.platform,
          applications:configuration.applications};
}
function hookIdentity(name, address) {
  return 'native://' + name + '@' + address.toString() + '/pid/' + Process.id;
}
function install(name, pathArgument) {
  const address = Module.findGlobalExportByName(name);
  if (address === null) return;
  const identity = hookIdentity(name, address);
  Interceptor.attach(address, {
    onEnter(args) {
      try { this.canaryPath = args[pathArgument].readUtf8String(); } catch (_) { this.canaryPath = null; }
    },
    onLeave(retval) {
      if (request === null || observed || this.canaryPath !== request.canary_path) return;
      let result;
      try { result = retval.toInt32() >= 0 ? 'ALLOWED' : 'DENIED'; } catch (_) { return; }
      observed = true;
      const common = Object.assign({}, request.common);
      common.type = 'file_access_renderer_bound';
      common.binding = binding;
      common.execution_id = executionId;
      common.process_identity = processIdentity;
      common.source_process = sourceProcess();
      common.observation_timestamp = new Date().toISOString();
      common.event_monotonic_ms = monotonicNow();
      common.hook = 'chromium.renderer.CanaryAccess';
      common.hook_identities = hooks;
      send(common);
      common.type = 'file_access_renderer_observation';
      common.binding = binding;
      common.execution_id = executionId;
      common.process_identity = processIdentity;
      common.source_process = sourceProcess();
      common.observation_timestamp = new Date().toISOString();
      common.event_monotonic_ms = monotonicNow();
      common.renderer_result = result;
      common.renderer_evidence = true;
      common.hook = 'chromium.renderer.CanaryAccess';
      common.method = name;
      common.hook_identity = identity;
      send(common);
    }
  });
  hooks[name] = identity;
}
install('openat', 1);
install('open', 0);
install('open64', 0);
if (Object.keys(hooks).length === 0) throw Error('No native open Hook symbol is available');
send({type:'file_access_renderer_ready', binding:binding, fixture_id:binding.file_access_fixture.fixture_id,
      execution_id:executionId, process_identity:processIdentity, source_process:sourceProcess(),
      hook:'chromium.renderer.CanaryAccess', hook_identities:hooks,
      observation_timestamp:new Date().toISOString()});
rpc.exports.bindRequest = function (value) {
  if (request !== null) throw Error('Renderer Request is already bound');
  if (!value || !value.common || typeof value.canary_path !== 'string'
      || value.common.fixture_id !== binding.file_access_fixture.fixture_id
      || value.common.scenario !== binding.file_access_fixture.scenario
      || value.common.dispatch_id !== binding.dispatch_id) throw Error('Renderer Request identity mismatch');
  request = value;
  // One App can have several Renderer PIDs. Bind every candidate; only the
  // Renderer that actually opens the Canary emits the bound Observation below.
  return true;
};
"""



class RendererEvidenceProducer:
    """Own the auxiliary Frida attachments for one governed main Execution."""

    def __init__(self, devices, contract, execution_id: str, emit: Callable[[dict], None]) -> None:
        self.devices = devices
        self.adapter = devices.frida
        self.contract = contract
        self.execution_id = execution_id
        self.binding = contract.metadata["active_delivery_binding"]
        self.emit = emit
        self._device = None
        self._spawn_callback = None
        self._renderers: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._spawn_condition = threading.Condition(self._lock)
        self._active_spawn_callbacks = 0
        self._close_done = threading.Event()
        self._closed = False
        self._renderer_task_locked = False
        self._main_ready = False
        self._pending_messages = []
        self.diagnostics: dict[str, Any] = {
            "status": "NOT_STARTED", "spawn_events": [], "renderers": [], "errors": [],
        }

    def start(self) -> None:
        if not isinstance(self.adapter, FridaAdapter):
            raise RuntimeError("Synthetic Frida Adapters cannot produce real Renderer Evidence")
        self.adapter.acquire_renderer_task(
            self.contract.target.device_serial, self.contract.target.package_name
        )
        self._renderer_task_locked = True
        self._device = self.adapter._get_device(self.contract.target.device_serial)
        self._spawn_callback = self._on_spawn
        self.adapter.register_spawn_listener(
            self.contract.target.device_serial, self._spawn_callback
        )
        try:
            self.adapter.acquire_spawn_gating(self.contract.target.device_serial)
        except Exception:
            self.adapter.unregister_spawn_listener(
                self.contract.target.device_serial, self._spawn_callback
            )
            self._spawn_callback = None
            self.adapter.release_renderer_task(
                self.contract.target.device_serial, self.contract.target.package_name
            )
            self._renderer_task_locked = False
            raise
        self.diagnostics["status"] = "SPAWN_GATING_ENABLED"
        # Only a fresh, spawn-gated Renderer is hooked synchronously. Existing
        # sandboxed processes may be reused by Chromium but can also be stale or
        # already have a failed agent channel; attaching to them here can block
        # the governed main Script before even hooks_installed is emitted.

    def release(self) -> None:
        """Keep the primary hooks_installed message first in canonical Evidence."""
        with self._lock:
            self._main_ready = True
            pending = self._pending_messages
            self._pending_messages = []
        for message in pending:
            self.emit(message)

    def _owned_applications(self, pid: int) -> list[str] | None:
        processes = self.adapter._call_with_deadline(self._device.enumerate_processes, scope="full")
        for process in processes:
            if process.pid == pid and "sandboxed_process" in process.name:
                applications = (getattr(process, "parameters", {}) or {}).get("applications") or []
                return applications if self.contract.target.package_name in applications else None
        return None

    def _error(self, stage: str, error: Exception) -> None:
        detail = str(error)[:500]
        item = {"stage": stage, "detail": detail}
        code = getattr(error, "error_code", None)
        context = getattr(error, "context", None)
        if code:
            item["code"] = code
        if isinstance(context, dict) and context.get("reason"):
            item["reason"] = str(context["reason"])[:500]
        self.diagnostics["errors"].append(item)
        self.diagnostics["status"] = "HOOK_INSTALL_FAILED" if stage in {"attach", "script", "load"} else "DEGRADED"

    def _on_spawn(self, spawn) -> bool:
        # Register the callback before releasing the lock. close() can then mark
        # this Producer closed and wait for this callback without holding the lock.
        with self._lock:
            if self._closed:
                return False
            self._active_spawn_callbacks += 1
        try:
            identifier = str(getattr(spawn, "identifier", ""))
            pid = int(getattr(spawn, "pid", 0))
            event = {"identifier": identifier, "pid": pid, "parent_pid": getattr(spawn, "parent", None)}
            self.diagnostics["spawn_events"].append(event)
            if "sandboxed_process" not in identifier:
                return False
            try:
                applications = self._owned_applications(pid)
            except Exception as exc:
                self._error("identity", exc)
                return False
            if applications is None:
                return False
            # close() may have started while identity lookup was running. Do not
            # create a Renderer Session, Script, or PID lease after that point.
            with self._lock:
                if self._closed:
                    return False
            return bool(self._attach_renderer(identifier, pid, applications=applications, resume=True))
        finally:
            with self._lock:
                self._active_spawn_callbacks -= 1
                self._spawn_condition.notify_all()

    def _attach_renderer(self, identifier: str, pid: int, *, applications: list[str], resume: bool) -> bool:
        auxiliary_id = f"EXE_{uuid.uuid4().hex}"
        attachment = None
        owns_renderer = False
        try:
            owns_renderer = self.adapter.acquire_renderer_process(
                self.contract.target.device_serial, pid, self.execution_id
            )
            if not owns_renderer:
                # A duplicate Spawn Event for this Producer's exact auxiliary
                # execution must not attach again or resume the held Renderer twice.
                return True
            attachment = self.adapter.attach_process(self.contract.target.device_serial, pid)
            if "sandboxed_process" not in attachment.process_name:
                raise ValueError("Spawn identity changed before Renderer Attach")
            process_identity = self.devices.get_process_identity(
                self.contract.target.device_serial, self.contract.target.package_name,
                attachment.process_name, pid,
            )
            source = renderer_source(
                self.binding, self.execution_id, process_identity,
                attachment.process_name, applications, pid,
            )
            self.adapter.create_script(
                attachment.attachment_id, auxiliary_id, source,
                lambda message, data=None: self._on_message(auxiliary_id, message),
            )
            self.adapter.load_script(auxiliary_id)
            with self._lock:
                self._renderers[auxiliary_id] = {
                    "attachment_id": attachment.attachment_id, "pid": pid,
                    "process_name": attachment.process_name, "process_identity": process_identity,
                    "source_sha256": hashlib.sha256(source.encode()).hexdigest(), "bound": False,
                    "lease_pid": pid,
                }
            self.diagnostics["renderers"].append(dict(self._renderers[auxiliary_id]))
            self.diagnostics["status"] = "RENDERER_HOOK_INSTALLED"
        except Exception as exc:
            self._error("attach" if attachment is None else "load", exc)
            try:
                if attachment is not None:
                    try:
                        self.adapter.unload_script(auxiliary_id)
                    except Exception:
                        pass
                    self.adapter.detach_session(attachment.attachment_id)
            except Exception as cleanup_error:
                self._error("cleanup", cleanup_error)
        finally:
            with self._lock:
                retain_renderer_lease = auxiliary_id in self._renderers
            if owns_renderer and not retain_renderer_lease:
                try:
                    self.adapter.release_renderer_process(
                        self.contract.target.device_serial, pid, self.execution_id
                    )
                except Exception as cleanup_error:
                    self._error("renderer_lease_cleanup", cleanup_error)
            if resume and owns_renderer:
                self._resume(pid)
        return owns_renderer

    def _resume(self, pid: int) -> None:
        try:
            self.adapter._call_with_deadline(self._device.resume, pid)
        except Exception as exc:
            self._error("resume", exc)

    def _on_message(self, auxiliary_id: str, message: Any) -> None:
        if not isinstance(message, dict) or message.get("type") != "send":
            fixture = self.binding["file_access_fixture"]
            message = {"type": "send", "payload": {
                "type": "file_access_error", "binding": self.binding,
                "fixture_id": fixture["fixture_id"], "detail": "Renderer Script runtime error",
            }}
        else:
            payload = message.get("payload")
            if not isinstance(payload, dict) or payload.get("binding") != self.binding:
                return
            if payload.get("type") == "file_access_renderer_bound":
                with self._lock:
                    if auxiliary_id in self._renderers:
                        self._renderers[auxiliary_id]["bound"] = True
        with self._lock:
            if not self._main_ready:
                self._pending_messages.append(message)
                return
        self.emit(message)

    def bind_request(self, common: dict) -> bool:
        """Bind the exact Request in every candidate Renderer for this App."""
        with self._lock:
            candidates = list(self._renderers.items())
        if not candidates:
            self.diagnostics["status"] = "RENDERER_UNAVAILABLE"
            self.diagnostics["errors"].append({
                "stage": "bind", "detail": "No controlled Renderer is available for this Request",
            })
            return False
        try:
            parsed = urlsplit(str(common.get("resource_uri")))
            path = unquote(parsed.path)
            if parsed.scheme != "file" or parsed.netloc or not path.endswith("/canary.txt"):
                raise ValueError("Renderer Request is not the fixed file Canary")
            bound_count = 0
            for auxiliary_id, _renderer in candidates:
                script = self.adapter._scripts[auxiliary_id].script
                script.exports_sync.bind_request({"common": common, "canary_path": path})
                bound_count += 1
            self.diagnostics["renderer_request_binding"] = {
                "candidate_count": len(candidates), "bound_count": bound_count,
            }
            return True
        except Exception as exc:
            self._error("bind", exc)
            return False

    def close(self) -> None:
        with self._lock:
            if self._closed:
                # A concurrent first close may still be cleaning up. Wait for it
                # instead of returning early and making repeated close non-idempotent.
                while not self._close_done.is_set():
                    if not self._spawn_condition.wait(30):
                        raise RuntimeError("Renderer Producer close timed out")
                return
            self._closed = True
            while self._active_spawn_callbacks:
                if not self._spawn_condition.wait(30):
                    raise RuntimeError("Renderer Spawn callback did not finish during close")
            renderers = list(self._renderers.items())
            self._renderers.clear()
        for execution_id, renderer in renderers:
            try:
                self.adapter.unload_script(execution_id)
            except Exception as exc:
                self._error("unload", exc)
            try:
                self.adapter.detach_session(renderer["attachment_id"])
            except Exception as exc:
                self._error("detach", exc)
            try:
                self.adapter.release_renderer_process(
                    self.contract.target.device_serial, renderer["lease_pid"], self.execution_id
                )
            except Exception as exc:
                self._error("renderer_lease_cleanup", exc)
        if self._device is not None:
            if self._spawn_callback is not None:
                try:
                    self.adapter.unregister_spawn_listener(
                        self.contract.target.device_serial, self._spawn_callback
                    )
                    self._spawn_callback = None
                except Exception as exc:
                    self._error("listener_cleanup", exc)
            try:
                self.adapter.release_spawn_gating(self.contract.target.device_serial)
                if self.diagnostics["status"] != "HOOK_INSTALL_FAILED":
                    self.diagnostics["status"] = "CLOSED"
            except Exception as exc:
                self._error("spawn_gating_cleanup", exc)
        # The Renderer Task lock is intentionally last: another Producer for this
        # same App must not begin while this Producer can still receive a Spawn.
        if self._renderer_task_locked:
            try:
                self.adapter.release_renderer_task(
                    self.contract.target.device_serial, self.contract.target.package_name
                )
                self._renderer_task_locked = False
            except Exception as exc:
                self._error("renderer_task_lock_cleanup", exc)
        self.diagnostics["cleanup_complete"] = not any(
            item["stage"] in {"unload", "detach", "renderer_lease_cleanup", "renderer_task_lock_cleanup", "listener_cleanup", "spawn_gating_cleanup"}
            for item in self.diagnostics["errors"]
        )
        with self._lock:
            self._close_done.set()
            self._spawn_condition.notify_all()
