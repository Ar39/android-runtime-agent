"""Strict local HTTP API. It intentionally exposes no shell or Frida Script route."""

from __future__ import annotations

import asyncio
import logging
import re
import threading
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Path, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import __version__
from ..config import RuntimeConfig, load_config
from ..errors import ErrorDetail, RuntimeEngineError
from ..models import (
    DeviceInfo,
    DeviceListResponse,
    HealthResponse,
    RunningAppsResult,
    RuntimeObservation,
    RuntimeSession,
    SessionCreateRequest,
)
from ..active.models import (
    ActiveApprovalRequest,
    ActiveApprovalRequestView,
    ActiveAuthorizationRequest,
    ActiveValidationPrepareRequest,
    ActiveValidationResponse,
)
from ..intents.decision_models import IntentOrchestrationRequest, IntentOrchestrationResponse
from ..scripts.models import ScriptEvidence, ScriptExecutionRecord
from ..tasks.models import (
    ObservationBatch,
    RuntimeTask,
    TaskResult,
    TaskTypeDescriptor,
)
from ..webview.models import WebViewTestInput, WebViewTestReport
from ..service import RuntimeService
from ..validation import ACTIVE_VALIDATION_PATTERN, EXECUTION_PATTERN, SERIAL_PATTERN, SESSION_PATTERN, TASK_PATTERN, WEBVIEW_TEST_RUN_PATTERN

logger = logging.getLogger(__name__)


def _error_response(error: ErrorDetail, http_status: int) -> JSONResponse:
    return JSONResponse(status_code=http_status, content=error.model_dump(mode="json"))


def create_app(config: RuntimeConfig | None = None, service: RuntimeService | None = None) -> FastAPI:
    runtime_config = config or load_config()
    runtime = service or RuntimeService(runtime_config)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        runtime.shutdown()

    app = FastAPI(
        title="Android Runtime Engine",
        version=__version__,
        description="Phase 2 governed Runtime Tasks and dynamic Frida Script execution",
        lifespan=lifespan,
    )
    app.state.service = runtime
    app.state.runtime_config = runtime_config

    @app.middleware("http")
    async def request_deadline(request: Request, call_next: Any):
        try:
            return await asyncio.wait_for(
                call_next(request), timeout=runtime_config.api.request_timeout_seconds
            )
        except (asyncio.TimeoutError, TimeoutError):
            lifecycle = re.fullmatch(
                r"/api/v1/sessions/(SES_[a-f0-9]{32})/(attach|detach)",
                request.url.path,
            )
            if lifecycle:
                session_id, operation = lifecycle.groups()
                error = ErrorDetail(
                    error_code="REQUEST_TIMEOUT",
                    error_message=(
                        f"Request deadline exceeded; synchronous {operation} may still be running. "
                        "Poll the Runtime Session before any retry; this response is not a final operation result"
                    ),
                    retryable=False,
                    context={
                        "path": request.url.path,
                        "session_id": session_id,
                        "operation": operation,
                        "operation_may_still_be_running": True,
                        "poll_url": f"/api/v1/sessions/{session_id}",
                    },
                )
            else:
                error = ErrorDetail(
                    error_code="REQUEST_TIMEOUT",
                    error_message="Runtime API request exceeded its deadline",
                    retryable=True,
                    context={"path": request.url.path},
                )
            return _error_response(error, 504)

    @app.exception_handler(RuntimeEngineError)
    async def runtime_error_handler(request: Request, exc: RuntimeEngineError) -> JSONResponse:
        return _error_response(exc.detail, exc.http_status)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        fields = [
            {
                "field": ".".join(str(part) for part in item.get("loc", ())),
                "message": item.get("msg", "invalid value"),
                "type": item.get("type", "validation_error"),
            }
            for item in exc.errors()
        ]
        error = ErrorDetail(
            error_code="SCHEMA_VALIDATION_ERROR",
            error_message="Request does not match the API schema",
            retryable=False,
            context={"fields": fields},
        )
        return _error_response(error, 422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        error = ErrorDetail(
            error_code="HTTP_ROUTE_ERROR" if exc.status_code != 404 else "ROUTE_NOT_FOUND",
            error_message="The requested API route or method is not available" if exc.status_code == 404 else str(exc.detail),
            retryable=False,
            context={"path": request.url.path, "status_code": exc.status_code},
        )
        return _error_response(error, exc.status_code)

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled Runtime API error type=%s path=%s", type(exc).__name__, request.url.path)
        error = ErrorDetail(
            error_code="INTERNAL_RUNTIME_ERROR",
            error_message="An unexpected Runtime Engine error occurred",
            retryable=False,
            context={"path": request.url.path},
        )
        return _error_response(error, 500)

    # Starlette 1.x may wrap an unexpected worker exception in ExceptionGroup
    # while traversing the request-deadline middleware.
    app.add_exception_handler(ExceptionGroup, unexpected_error_handler)

    def get_service() -> RuntimeService:
        return runtime

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return get_service().devices.runtime_status()

    @app.get("/api/v1/devices", response_model=DeviceListResponse)
    def list_devices() -> DeviceListResponse:
        return get_service().devices.list_devices()

    @app.get("/api/v1/devices/{serial}", response_model=DeviceInfo)
    def get_device(
        serial: str = Path(pattern=SERIAL_PATTERN, max_length=128),
    ) -> DeviceInfo:
        return get_service().devices.get_device_info(serial)

    @app.get("/api/v1/devices/{serial}/apps/running", response_model=RunningAppsResult)
    def list_running_apps(
        serial: str = Path(pattern=SERIAL_PATTERN, max_length=128),
    ) -> RunningAppsResult:
        return get_service().inspector.list_running_apps(serial)

    @app.post(
        "/api/v1/sessions",
        response_model=RuntimeSession,
        status_code=status.HTTP_201_CREATED,
    )
    def create_session(request: SessionCreateRequest) -> RuntimeSession:
        return get_service().sessions.create_session(
            request.device_serial, request.package_name, request.pid
        )

    @app.get("/api/v1/sessions/{session_id}", response_model=RuntimeSession)
    def get_session(
        session_id: str = Path(pattern=SESSION_PATTERN, max_length=36),
    ) -> RuntimeSession:
        return get_service().sessions.get_session(session_id)

    @app.post("/api/v1/sessions/{session_id}/attach", response_model=RuntimeSession)
    def attach_session(
        session_id: str = Path(pattern=SESSION_PATTERN, max_length=36),
    ) -> RuntimeSession:
        return get_service().sessions.attach_session(session_id)

    @app.post("/api/v1/sessions/{session_id}/detach", response_model=RuntimeSession)
    def detach_session(
        session_id: str = Path(pattern=SESSION_PATTERN, max_length=36),
    ) -> RuntimeSession:
        return get_service().sessions.detach_session(session_id)

    @app.get("/api/v1/sessions/{session_id}/observation", response_model=RuntimeObservation)
    def get_observation(
        session_id: str = Path(pattern=SESSION_PATTERN, max_length=36),
    ) -> RuntimeObservation:
        return get_service().sessions.get_observation(session_id)

    @app.get("/api/v1/task-types", response_model=list[TaskTypeDescriptor])
    def list_task_types() -> list[TaskTypeDescriptor]:
        return get_service().tasks.list_task_types()

    @app.post("/api/v1/tasks", response_model=TaskResult, status_code=status.HTTP_202_ACCEPTED)
    def submit_task(task: RuntimeTask) -> TaskResult:
        if "active_validation_id" in task.metadata:
            raise RuntimeEngineError("ACTIVE_SUBMIT_REQUIRED", "Use Active Validation submit", http_status=403)
        return get_service().tasks.submit_task(task)

    @app.get("/api/v1/tasks/{task_id}", response_model=TaskResult)
    def get_task(task_id: str = Path(pattern=TASK_PATTERN, max_length=37)) -> TaskResult:
        return get_service().tasks.get_task(task_id)

    @app.post("/api/v1/tasks/{task_id}/cancel", response_model=TaskResult)
    def cancel_task(task_id: str = Path(pattern=TASK_PATTERN, max_length=37)) -> TaskResult:
        return get_service().tasks.cancel_task(task_id)

    @app.get("/api/v1/tasks/{task_id}/observations", response_model=ObservationBatch)
    def get_task_observations(task_id: str = Path(pattern=TASK_PATTERN, max_length=37)) -> ObservationBatch:
        return get_service().tasks.get_observations(task_id)

    @app.get("/api/v1/script-executions/{execution_id}", response_model=ScriptExecutionRecord)
    def get_script_execution(
        execution_id: str = Path(pattern=EXECUTION_PATTERN, max_length=36),
    ) -> ScriptExecutionRecord:
        return get_service().tasks.get_script_execution(execution_id)

    @app.post("/api/v1/script-executions/{execution_id}/stop", response_model=ScriptExecutionRecord)
    def stop_script_execution(
        execution_id: str = Path(pattern=EXECUTION_PATTERN, max_length=36),
    ) -> ScriptExecutionRecord:
        return get_service().tasks.stop_script_execution(execution_id)

    @app.get("/api/v1/script-executions/{execution_id}/evidence", response_model=ScriptEvidence)
    def get_script_evidence(
        execution_id: str = Path(pattern=EXECUTION_PATTERN, max_length=36),
    ) -> ScriptEvidence:
        return get_service().tasks.get_script_evidence(execution_id)

    @app.post("/api/v1/intents/validation/orchestration", response_model=IntentOrchestrationResponse)
    def orchestrate_intent_validation(request: IntentOrchestrationRequest) -> IntentOrchestrationResponse:
        orchestrator = get_service().intent_orchestrator
        if request.operation == "PREPARE":
            return orchestrator.prepare(request)
        if request.operation == "SUBMIT":
            return orchestrator.submit(request)
        return orchestrator.evaluate(request)

    @app.post(
        "/api/v1/active-validations/prepare",
        response_model=ActiveValidationResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def prepare_active_validation(request: ActiveValidationPrepareRequest) -> ActiveValidationResponse:
        return get_service().active_validation.prepare(request)

    @app.post(
        "/api/v1/active-validations/{validation_id}/approval-request",
        response_model=ActiveApprovalRequestView,
    )
    def request_active_validation_approval(
        request: ActiveApprovalRequest,
        validation_id: str = Path(pattern=ACTIVE_VALIDATION_PATTERN, max_length=36),
    ) -> ActiveApprovalRequestView:
        return get_service().active_validation.request_approval(validation_id, request)

    @app.post(
        "/api/v1/active-validations/{validation_id}/authorize",
        response_model=ActiveValidationResponse,
    )
    def authorize_active_validation(
        request: ActiveAuthorizationRequest,
        validation_id: str = Path(pattern=ACTIVE_VALIDATION_PATTERN, max_length=36),
    ) -> ActiveValidationResponse:
        return get_service().active_validation.authorize(validation_id, request)

    @app.post(
        "/api/v1/active-validations/{validation_id}/submit",
        response_model=ActiveValidationResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def submit_active_validation(
        validation_id: str = Path(pattern=ACTIVE_VALIDATION_PATTERN, max_length=36),
    ) -> ActiveValidationResponse:
        return get_service().active_validation.submit(validation_id)

    @app.get(
        "/api/v1/active-validations/{validation_id}",
        response_model=ActiveValidationResponse,
    )
    def get_active_validation(
        validation_id: str = Path(pattern=ACTIVE_VALIDATION_PATTERN, max_length=36),
    ) -> ActiveValidationResponse:
        return get_service().active_validation.get_status(validation_id)

    @app.post(
        "/api/v1/active-validations/{validation_id}/cancel",
        response_model=ActiveValidationResponse,
    )
    def cancel_active_validation(
        validation_id: str = Path(pattern=ACTIVE_VALIDATION_PATTERN, max_length=36),
    ) -> ActiveValidationResponse:
        return get_service().active_validation.cancel(validation_id)

    @app.post(
        "/api/v1/webview/navigation/active-validation/prepare",
        response_model=ActiveValidationResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def prepare_webview_navigation_validation(test_input: WebViewTestInput) -> ActiveValidationResponse:
        return get_service().active_validation.prepare_navigation_validation(test_input)

    @app.post("/api/v1/webview/tests", response_model=WebViewTestReport)
    def run_webview_test(test_input: WebViewTestInput) -> WebViewTestReport:
        return get_service().webview.run(test_input)

    @app.get("/api/v1/webview/tests/{test_run_id}", response_model=WebViewTestReport)
    def get_webview_test_report(
        test_run_id: str = Path(pattern=WEBVIEW_TEST_RUN_PATTERN, max_length=36),
    ) -> WebViewTestReport:
        return get_service().webview.get_report(test_run_id)

    return app


_lazy_app: FastAPI | None = None
_lazy_app_lock = threading.Lock()


def __getattr__(name: str) -> Any:
    """Preserve ASGI ``app`` compatibility with one lazy RuntimeService instance."""
    global _lazy_app
    if name == "app":
        if _lazy_app is None:
            with _lazy_app_lock:
                if _lazy_app is None:
                    _lazy_app = create_app()
        return _lazy_app
    raise AttributeError(name)
