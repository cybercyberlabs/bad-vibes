from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


TABLE_METHODS = {"get", "post", "patch", "delete"}
SENSITIVE_FIELD_HINTS = {
    "token",
    "email",
    "password",
    "secret",
    "apikey",
    "api_key",
    "service_role",
    "invited_by_email",
}


@dataclass(slots=True)
class TableDef:
    name: str
    methods: set[str] = field(default_factory=set)
    fields: set[str] = field(default_factory=set)
    required_fields: set[str] = field(default_factory=set)
    row_filters: set[str] = field(default_factory=set)
    properties: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(slots=True)
class RpcDef:
    name: str
    methods: set[str] = field(default_factory=set)
    args: set[str] = field(default_factory=set)


@dataclass(slots=True)
class SchemaSnapshot:
    source: str
    swagger_version: str | None
    host: str | None
    security_documented: bool
    tables: dict[str, TableDef]
    rpcs: dict[str, RpcDef]
    raw: dict[str, Any]


def load_schema_file(path: str | Path) -> SchemaSnapshot:
    path = Path(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    return parse_schema(payload, source=str(path))


def parse_schema(payload: dict[str, Any], source: str = "<memory>") -> SchemaSnapshot:
    definitions = payload.get("definitions", {})
    parameters = payload.get("parameters", {})
    paths = payload.get("paths", {})

    tables: dict[str, TableDef] = {}
    rpcs: dict[str, RpcDef] = {}

    for raw_path, operations in paths.items():
        if not isinstance(operations, dict):
            continue

        if raw_path.startswith("/rpc/"):
            rpc_name = raw_path.split("/rpc/", 1)[1]
            rpc = rpcs.setdefault(rpc_name, RpcDef(name=rpc_name))
            for method, operation in operations.items():
                if not isinstance(operation, dict):
                    continue
                rpc.methods.add(method.lower())
                for param in operation.get("parameters", []):
                    if "$ref" in param:
                        continue
                    schema = param.get("schema", {})
                    properties = schema.get("properties", {})
                    rpc.args.update(properties.keys())
                    if param.get("name") and param.get("in") == "query":
                        rpc.args.add(param["name"])
            continue

        if raw_path == "/":
            continue

        table_name = raw_path.lstrip("/")
        table = tables.setdefault(table_name, TableDef(name=table_name))
        definition = definitions.get(table_name, {})
        properties = definition.get("properties", {})
        table.fields.update(properties.keys())
        table.properties.update(properties)
        table.required_fields.update(definition.get("required", []))

        for method, operation in operations.items():
            lower_method = method.lower()
            if lower_method not in TABLE_METHODS or not isinstance(operation, dict):
                continue
            table.methods.add(lower_method)
            for param in operation.get("parameters", []):
                ref = param.get("$ref")
                if not ref:
                    continue
                prefix = f"#/parameters/rowFilter.{table_name}."
                if ref.startswith(prefix):
                    table.row_filters.add(ref.removeprefix(prefix))

    security_documented = bool(payload.get("securityDefinitions") or payload.get("security"))

    return SchemaSnapshot(
        source=source,
        swagger_version=payload.get("swagger"),
        host=payload.get("host"),
        security_documented=security_documented,
        tables=tables,
        rpcs=rpcs,
        raw=payload,
    )


def looks_sensitive(field_name: str) -> bool:
    lowered = field_name.lower()
    return any(hint in lowered for hint in SENSITIVE_FIELD_HINTS)
