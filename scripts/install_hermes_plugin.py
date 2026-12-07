#!/usr/bin/env python3
"""Install the project Plugin without overwriting any existing Hermes files."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hermes-home", type=Path, help="Isolated or existing Hermes home (default: ~/.hermes)")
    parser.add_argument("--enable", action="store_true", help="Explicitly enable the Plugin in this Hermes home")
    args = parser.parse_args()

    project = Path(__file__).resolve().parents[1]
    source = project / "hermes" / "plugin" / "android_runtime"
    hermes_home = (args.hermes_home or Path(os.getenv("HERMES_HOME", "~/.hermes"))).expanduser().resolve()
    target = hermes_home / "plugins" / "android-runtime"
    if target.exists():
        print(json.dumps({"installed": False, "error": f"Refusing to overwrite existing path: {target}"}))
        return 2
    if not (source / "plugin.yaml").is_file():
        print(json.dumps({"installed": False, "error": "Plugin source is incomplete"}))
        return 2

    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    environment = os.environ.copy()
    environment["HERMES_HOME"] = str(hermes_home)
    doctor = subprocess.run(
        ["hermes", "plugins", "doctor", str(target), "--ci"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
        env=environment,
    )
    result = {
        "installed": doctor.returncode == 0,
        "plugin_path": str(target),
        "doctor_exit_code": doctor.returncode,
        "enabled": False,
    }
    if doctor.returncode != 0:
        result["error"] = (doctor.stderr or doctor.stdout)[-2000:]
        print(json.dumps(result, indent=2))
        return doctor.returncode
    if args.enable:
        enabled = subprocess.run(
            ["hermes", "plugins", "enable", "android-runtime"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
            env=environment,
        )
        result["enabled"] = enabled.returncode == 0
        if enabled.returncode != 0:
            result["error"] = (enabled.stderr or enabled.stdout)[-2000:]
            print(json.dumps(result, indent=2))
            return enabled.returncode
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
