"""Small atomic JSON store; no database or alternate execution state engine."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path

from ..errors import RuntimeEngineError, not_found
from .models import ActiveValidation


class ActiveValidationStore:
    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)
        self._records: dict[str, ActiveValidation] = {}
        self._lock = threading.RLock()
        self._restore()

    def _restore(self) -> None:
        if not self.state_dir.exists():
            return
        for path in sorted(self.state_dir.glob("VAL_*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                if document.get("schema_version") != "1.0":
                    raise ValueError("unsupported Active Validation state document")
                record = ActiveValidation.model_validate(document["validation"])
            except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                raise RuntimeEngineError(
                    "ACTIVE_VALIDATION_STATE_INVALID",
                    "A persisted Active Validation record could not be restored",
                    context={"path": str(path), "reason": str(exc)[:300]},
                    http_status=500,
                ) from exc
            if path.stem != record.validation_id or record.validation_id in self._records:
                raise RuntimeEngineError(
                    "ACTIVE_VALIDATION_STATE_INVALID",
                    "Active Validation identity is inconsistent or duplicated",
                    context={"path": str(path)},
                    http_status=500,
                )
            self._records[record.validation_id] = record

    def _save_locked(self, record: ActiveValidation) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_dir / f"{record.validation_id}.json"
        descriptor: int | None = None
        temporary: str | None = None
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=f".{record.validation_id}.", dir=self.state_dir)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                descriptor = None
                json.dump(
                    {"schema_version": "1.0", "validation": record.model_dump(mode="json")},
                    handle,
                    indent=2,
                    sort_keys=True,
                )
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            temporary = None
        except (OSError, TypeError, ValueError) as exc:
            raise RuntimeEngineError(
                "ACTIVE_VALIDATION_PERSISTENCE_FAILED",
                "Unable to persist Active Validation state",
                context={"validation_id": record.validation_id, "reason": str(exc)},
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

    def add(self, record: ActiveValidation) -> ActiveValidation:
        with self._lock:
            if record.validation_id in self._records:
                raise RuntimeEngineError(
                    "ACTIVE_VALIDATION_ALREADY_EXISTS",
                    "The Active Validation ID already exists",
                    context={"validation_id": record.validation_id},
                    http_status=409,
                )
            self._save_locked(record)
            self._records[record.validation_id] = record.model_copy(deep=True)
            return record.model_copy(deep=True)

    def get(self, validation_id: str) -> ActiveValidation:
        with self._lock:
            record = self._records.get(validation_id)
            if record is None:
                raise not_found(
                    "ACTIVE_VALIDATION_NOT_FOUND",
                    "The Active Validation record does not exist",
                    {"validation_id": validation_id},
                )
            return record.model_copy(deep=True)

    def save(self, record: ActiveValidation) -> ActiveValidation:
        with self._lock:
            if record.validation_id not in self._records:
                raise not_found(
                    "ACTIVE_VALIDATION_NOT_FOUND",
                    "The Active Validation record does not exist",
                    {"validation_id": record.validation_id},
                )
            self._save_locked(record)
            self._records[record.validation_id] = record.model_copy(deep=True)
            return record.model_copy(deep=True)
