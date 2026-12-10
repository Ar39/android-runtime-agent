"""Allowlisted Runtime Task types and their independent parameter schemas."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..intents.candidate_models import IntentCandidateAnalysisParameters
from ..intents.models import IntentObservationTaskParameters, IntentSurfaceDiscoveryParameters
from ..scripts.models import FridaScriptInput
from .models import (
    AppProcessInfoParameters,
    AppProcessListParameters,
    AppRuntimeAttachParameters,
    AppRuntimeDetachParameters,
    DeviceInfoParameters,
    FridaScriptStopParameters,
    RuntimeObservationParameters,
    TaskType,
    TaskTypeDescriptor,
)


@dataclass(frozen=True)
class TaskTypeRegistration:
    description: str
    parameter_model: type
    requires_attached: bool = False
    dynamic_script: bool = False


class TaskTypeRegistry:
    def __init__(self) -> None:
        self._types = {
            TaskType.DEVICE_INFO: TaskTypeRegistration(
                "Read Android/SDK/model/ABI/root-status and ADB state for the bound device",
                DeviceInfoParameters,
            ),
            TaskType.APP_PROCESS_LIST: TaskTypeRegistration(
                "List running app processes on the bound device only",
                AppProcessListParameters,
            ),
            TaskType.APP_PROCESS_INFO: TaskTypeRegistration(
                "Read process identity and liveness for the exact Session target",
                AppProcessInfoParameters,
            ),
            TaskType.RUNTIME_OBSERVATION: TaskTypeRegistration(
                "Collect the Phase 1 Runtime Observation for the bound Session",
                RuntimeObservationParameters,
            ),
            TaskType.APP_RUNTIME_ATTACH: TaskTypeRegistration(
                "Attach through the Phase 1 Session lifecycle",
                AppRuntimeAttachParameters,
            ),
            TaskType.APP_RUNTIME_DETACH: TaskTypeRegistration(
                "Detach through the Phase 1 Session lifecycle",
                AppRuntimeDetachParameters,
            ),
            TaskType.INTENT_SURFACE_DISCOVERY: TaskTypeRegistration(
                "Read and normalize the selected package's component and Deep Link declaration surface without dispatching Intents",
                IntentSurfaceDiscoveryParameters,
            ),
            TaskType.INTENT_RUNTIME_OBSERVATION: TaskTypeRegistration(
                "Passively observe actual Intent activity in the bound process without dispatching Intents",
                IntentObservationTaskParameters,
                requires_attached=True,
                dynamic_script=True,
            ),
            TaskType.INTENT_CANDIDATE_ANALYSIS: TaskTypeRegistration(
                "Analyze persisted Intent Surface and Observation Evidence and generate non-executable Validation Plans",
                IntentCandidateAnalysisParameters,
                requires_attached=False,
                dynamic_script=False,
            ),
            TaskType.FRIDA_SCRIPT_EXECUTE: TaskTypeRegistration(
                "Validate, execute, monitor, and collect evidence for a dynamic Frida Script",
                FridaScriptInput,
                requires_attached=True,
                dynamic_script=True,
            ),
            TaskType.FRIDA_SCRIPT_STOP: TaskTypeRegistration(
                "Request script stop and report the actual unload state",
                FridaScriptStopParameters,
                requires_attached=False,
                dynamic_script=True,
            ),
        }

    def get(self, task_type: TaskType) -> TaskTypeRegistration:
        try:
            return self._types[task_type]
        except KeyError as exc:
            raise ValueError(f"Unknown Runtime Task type: {task_type}") from exc

    def validate_parameters(self, task_type: TaskType, parameters: dict[str, Any]) -> Any:
        registration = self.get(task_type)
        return registration.parameter_model.model_validate(parameters)

    def descriptors(self) -> list[TaskTypeDescriptor]:
        return [
            TaskTypeDescriptor(
                task_type=task_type,
                description=registration.description,
                requires_attached=registration.requires_attached,
                dynamic_script=registration.dynamic_script,
                parameter_schema=registration.parameter_model.model_json_schema(),
            )
            for task_type, registration in self._types.items()
        ]

    def items(self):
        return self._types.items()


_REGISTRY = TaskTypeRegistry()


def get_task_registry() -> TaskTypeRegistry:
    return _REGISTRY
