"""Validate the checked-in API contract using pinned development dependencies."""

from pathlib import Path

import yaml
from openapi_spec_validator import validate

path = Path(__file__).resolve().parents[1] / "api/openapi.yaml"
specification = yaml.safe_load(path.read_text(encoding="utf-8"))
validate(specification)
print(f"OpenAPI validated: {len(specification['paths'])} paths")
