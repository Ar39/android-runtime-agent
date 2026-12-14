from __future__ import annotations

import importlib
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

from fastapi import FastAPI


def test_asgi_app_is_lazy_and_cached_without_eager_service(monkeypatch):
    module = importlib.import_module("android_runtime.api.app")
    service_module = importlib.import_module("android_runtime.service")
    with monkeypatch.context() as patch:
        service_type = Mock()
        patch.setattr(service_module, "RuntimeService", service_type)
        module = importlib.reload(module)
        service_type.assert_not_called()
        barrier = threading.Barrier(8)

        def first_touch(_):
            barrier.wait()
            return module.app

        with ThreadPoolExecutor(max_workers=8) as pool:
            apps = list(pool.map(first_touch, range(8)))
        assert all(app is apps[0] for app in apps)
        service_type.assert_called_once()
    importlib.reload(module)


def test_cli_attaches_operator_console_to_the_served_service(monkeypatch):
    module = importlib.import_module("android_runtime.__main__")
    config = SimpleNamespace(api=SimpleNamespace(host="127.0.0.1", port=8765))
    store = Mock()
    service = SimpleNamespace(active_validation=SimpleNamespace(store=store))
    app = FastAPI()
    app.state.service = service
    console = Mock()
    create = Mock(return_value=app)
    from_tty = Mock(return_value=console)
    run = Mock()
    monkeypatch.setattr(module, "load_config", Mock(return_value=config))
    monkeypatch.setattr(module, "create_app", create)
    monkeypatch.setattr(module.TrustedOperatorConsole, "from_controlling_tty", from_tty)
    monkeypatch.setattr(module.uvicorn, "run", run)
    monkeypatch.setattr(sys, "argv", ["android-runtime"])

    module.main()

    create.assert_called_once_with(config)
    from_tty.assert_called_once_with(store)
    console.start.assert_called_once_with()
    assert run.call_args.args[0] is app
    console.close.assert_called_once_with()


def test_cli_console_start_failure_closes_resources_and_runs_headless(monkeypatch):
    module = importlib.import_module("android_runtime.__main__")
    config = SimpleNamespace(api=SimpleNamespace(host="127.0.0.1", port=8765))
    store = Mock()
    service = SimpleNamespace(active_validation=SimpleNamespace(store=store))
    app = FastAPI()
    app.state.service = service
    console = Mock()
    console.start.side_effect = RuntimeError("can't start new thread")
    monkeypatch.setattr(module, "load_config", Mock(return_value=config))
    monkeypatch.setattr(module, "create_app", Mock(return_value=app))
    monkeypatch.setattr(module.TrustedOperatorConsole, "from_controlling_tty", Mock(return_value=console))
    run = Mock()
    monkeypatch.setattr(module.uvicorn, "run", run)
    monkeypatch.setattr(sys, "argv", ["android-runtime"])

    module.main()

    console.close.assert_called_once_with()
    assert run.call_args.args[0] is app
