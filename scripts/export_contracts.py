#!/usr/bin/env python3
"""Export the standalone Runtime Observation JSON Schema from its Pydantic contract."""

from __future__ import annotations

import json
from pathlib import Path

from android_runtime.models import RuntimeObservation


def main() -> None:
    project = Path(__file__).resolve().parents[1]
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://local.android-runtime/contracts/runtime_observation.schema.json",
        **RuntimeObservation.model_json_schema(),
    }
    target = project / "contracts" / "runtime_observation.schema.json"
    target.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(target)


if __name__ == "__main__":
    main()
