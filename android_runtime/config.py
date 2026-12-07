"""YAML/environment configuration with a loopback-only API safety invariant."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .errors import RuntimeEngineError


class APIConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    request_timeout_seconds: float = Field(default=35.0, gt=0, le=120)

    @field_validator("host")
    @classmethod
    def _loopback_only(cls, value: str) -> str:
        if value == "localhost":
            return value
        try:
            if not ipaddress.ip_address(value).is_loopback:
                raise ValueError("Runtime API must bind to a loopback address")
        except ValueError as exc:
            raise ValueError("Runtime API host must be 127.0.0.1, ::1, or localhost") from exc
        return value


class ADBConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    executable: str = "adb"
    timeout_seconds: float = Field(default=10.0, gt=0, le=120)

    @field_validator("executable")
    @classmethod
    def _single_executable(cls, value: str) -> str:
        if not value or value.strip() != value or any(char.isspace() for char in value):
            raise ValueError("adb.executable must be one executable path, without arguments")
        return value


class FridaConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float = Field(default=10.0, gt=0, le=120)


class SessionStorageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state_file: str = ".runtime/sessions.json"


class TaskConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state_dir: str = ".runtime/tasks"
    max_workers: int = Field(default=4, ge=1, le=16)
    script_output_max_bytes: int = Field(default=1_048_576, ge=1024, le=4_194_304)
    script_output_rate_per_second: int = Field(default=100, ge=1, le=1000)
    session_poll_seconds: float = Field(default=0.5, gt=0.05, le=5)


class RuntimeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api: APIConfig = APIConfig()
    adb: ADBConfig = ADBConfig()
    frida: FridaConfig = FridaConfig()
    sessions: SessionStorageConfig = SessionStorageConfig()
    tasks: TaskConfig = TaskConfig()


def _env_float(name: str, current: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return current
    try:
        return float(raw)
    except ValueError as exc:
        raise RuntimeEngineError(
            "INVALID_CONFIGURATION",
            f"{name} must be a number",
            context={"field": name},
            http_status=500,
        ) from exc


def _env_int(name: str, current: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return current
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeEngineError(
            "INVALID_CONFIGURATION",
            f"{name} must be an integer",
            context={"field": name},
            http_status=500,
        ) from exc


def load_config(path: str | Path | None = None) -> RuntimeConfig:
    config_path = Path(path or os.getenv("ANDROID_RUNTIME_CONFIG", "config/default.yaml"))
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        config = RuntimeConfig.model_validate(raw)
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise RuntimeEngineError(
            "INVALID_CONFIGURATION",
            f"Cannot load Runtime configuration: {exc}",
            context={"path": str(config_path)},
            http_status=500,
        ) from exc

    overrides = {
        "api": {
            "host": os.getenv("ANDROID_RUNTIME_HOST", config.api.host),
            "port": _env_int("ANDROID_RUNTIME_PORT", config.api.port),
            "request_timeout_seconds": _env_float(
                "ANDROID_RUNTIME_REQUEST_TIMEOUT_SECONDS", config.api.request_timeout_seconds
            ),
        },
        "adb": {
            "executable": os.getenv("ANDROID_RUNTIME_ADB_PATH", config.adb.executable),
            "timeout_seconds": _env_float(
                "ANDROID_RUNTIME_ADB_TIMEOUT_SECONDS", config.adb.timeout_seconds
            ),
        },
        "frida": {
            "timeout_seconds": _env_float(
                "ANDROID_RUNTIME_FRIDA_TIMEOUT_SECONDS", config.frida.timeout_seconds
            )
        },
        "sessions": {
            "state_file": os.getenv("ANDROID_RUNTIME_STATE_FILE", config.sessions.state_file)
        },
        "tasks": {
            "state_dir": os.getenv("ANDROID_RUNTIME_TASK_DIR", config.tasks.state_dir),
            "max_workers": config.tasks.max_workers,
            "script_output_max_bytes": config.tasks.script_output_max_bytes,
            "script_output_rate_per_second": config.tasks.script_output_rate_per_second,
            "session_poll_seconds": config.tasks.session_poll_seconds,
        },
    }
    try:
        return RuntimeConfig.model_validate(overrides)
    except (ValueError, TypeError) as exc:
        raise RuntimeEngineError(
            "INVALID_CONFIGURATION",
            f"Invalid environment configuration: {exc}",
            http_status=500,
        ) from exc
