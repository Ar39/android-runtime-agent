from __future__ import annotations

import importlib
import sys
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
        first = module.app
        second = module.app
        assert first is second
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
