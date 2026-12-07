"""Bounded, mode-0600 Frida Script source and evidence persistence."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from ..errors import RuntimeEngineError
from .models import (
    ConsoleOutputRecord,
    FridaMessageRecord,
    ScriptEvidence,
    ScriptExecutionRecord,
)


class ScriptEvidenceCollector:
    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)

    def _source_path(self, execution_id: str) -> Path:
        return self.state_dir / f"{execution_id}.js"

    def _evidence_path(self, execution_id: str) -> Path:
        return self.state_dir / f"{execution_id}.evidence.json"

    def _execution_source_path(self, execution_id: str) -> Path:
        return self.state_dir / f"{execution_id}.execution.js"

    @staticmethod
    def source_ref(execution_id: str) -> str:
        return f"script://{execution_id}/source"

    @staticmethod
    def execution_source_ref(execution_id: str) -> str:
        return f"script://{execution_id}/execution-source"

    @staticmethod
    def evidence_ref(execution_id: str) -> str:
        return f"script://{execution_id}/evidence"

    @staticmethod
    def _atomic_write(path: Path, content: str) -> None:
        descriptor: int | None = None
        temporary: str | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                descriptor = None
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            temporary = None
        except OSError as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_FAILED",
                "Unable to persist Script evidence",
                retryable=True,
                context={"path": path.name, "reason": str(exc)},
                http_status=500,
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def initialize(self, record: ScriptExecutionRecord, execution_source: str) -> None:
        self._atomic_write(self._source_path(record.execution_id), record.contract.source)
        self._atomic_write(self._execution_source_path(record.execution_id), execution_source)
        self.persist(record, [], [])

    def build(
        self,
        record: ScriptExecutionRecord,
        messages: list[FridaMessageRecord],
        console: list[ConsoleOutputRecord],
    ) -> ScriptEvidence:
        contract = record.contract
        return ScriptEvidence(
            script_id=contract.script_id,
            script_version=contract.script_version,
            execution_id=record.execution_id,
            task_id=contract.task_id,
            session_id=contract.session_id,
            device_serial=contract.target.device_serial,
            package_name=contract.target.package_name,
            process_name=contract.target.process_name,
            pid=contract.target.pid,
            process_identity=contract.target.process_identity,
            script_hash=contract.script_hash,
            script_source_ref=self.source_ref(record.execution_id),
            execution_source_hash=record.execution_source_hash,
            execution_source_ref=record.execution_source_ref,
            runtime_bridge=record.runtime_bridge,
            capabilities=contract.capabilities,
            validation_result=record.validation_result,
            execution_started_at=record.execution_started_at,
            execution_completed_at=record.execution_completed_at,
            execution_status=record.status,
            message_count=record.message_count,
            dropped_message_count=record.dropped_message_count,
            output_bytes=record.output_bytes,
            stop_requested_at=record.stop_requested_at,
            frida_messages=messages,
            console_output=console,
            error=record.error,
            observation_refs=[item.evidence_ref for item in record.observations if item.evidence_ref],
        )

    def persist(
        self,
        record: ScriptExecutionRecord,
        messages: list[FridaMessageRecord],
        console: list[ConsoleOutputRecord],
    ) -> None:
        evidence = self.build(record, messages, console)
        self._atomic_write(
            self._evidence_path(record.execution_id),
            evidence.model_dump_json(indent=2),
        )

    def get_evidence(self, execution_id: str) -> ScriptEvidence:
        path = self._evidence_path(execution_id)
        try:
            return ScriptEvidence.model_validate_json(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_NOT_FOUND",
                "Script evidence does not exist for this execution",
                context={"execution_id": execution_id},
                http_status=404,
            ) from exc
        except (OSError, ValueError) as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_INVALID",
                "Script evidence could not be read or validated",
                context={"execution_id": execution_id, "reason": str(exc)},
                http_status=500,
            ) from exc

    def read_execution_source(self, execution_id: str) -> str:
        try:
            return self._execution_source_path(execution_id).read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_NOT_FOUND",
                "Composed execution source is unavailable",
                context={"execution_id": execution_id},
                http_status=404,
            ) from exc
        except OSError as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_FAILED",
                "Unable to read composed execution source",
                context={"execution_id": execution_id, "reason": str(exc)},
                http_status=500,
            ) from exc

    def read_source(self, execution_id: str) -> str:
        try:
            return self._source_path(execution_id).read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_NOT_FOUND",
                "Original Script source is unavailable",
                context={"execution_id": execution_id},
                http_status=404,
            ) from exc
        except OSError as exc:
            raise RuntimeEngineError(
                "SCRIPT_EVIDENCE_FAILED",
                "Unable to read original Script source",
                context={"execution_id": execution_id, "reason": str(exc)},
                http_status=500,
            ) from exc
