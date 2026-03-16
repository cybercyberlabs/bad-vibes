from __future__ import annotations

from dataclasses import asdict, dataclass

from .schema import SchemaSnapshot, looks_sensitive


RISKY_FILTER_FIELDS = {"token", "email", "invited_by_email"}
WRITE_METHODS = {"post", "patch", "delete"}


@dataclass(slots=True)
class Finding:
    severity: str
    code: str
    message: str
    subject: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(slots=True)
class ComparisonReport:
    local_source: str
    live_source: str | None
    findings: list[Finding]

    def to_dict(self) -> dict[str, object]:
        return {
            "local_source": self.local_source,
            "live_source": self.live_source,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def analyze_schema(schema: SchemaSnapshot) -> list[Finding]:
    findings: list[Finding] = []

    if schema.swagger_version != "2.0":
        findings.append(
            Finding(
                severity="medium",
                code="unexpected_openapi_version",
                subject=schema.source,
                message=f"Expected Swagger/OpenAPI 2.0 export, found {schema.swagger_version!r}.",
            )
        )

    if schema.host:
        findings.append(
            Finding(
                severity="info",
                code="live_host_exposed",
                subject=schema.host,
                message=f"Schema references live host {schema.host}.",
            )
        )

    if not schema.security_documented:
        findings.append(
            Finding(
                severity="info",
                code="auth_not_documented",
                subject=schema.source,
                message="OpenAPI export does not document security requirements explicitly.",
            )
        )

    for table in sorted(schema.tables.values(), key=lambda item: item.name):
        writable_methods = sorted(table.methods & WRITE_METHODS)
        if len(writable_methods) >= 2:
            findings.append(
                Finding(
                    severity="medium",
                    code="broad_write_surface",
                    subject=table.name,
                    message=f"Table exposes multiple write methods: {', '.join(writable_methods)}.",
                )
            )

        sensitive_fields = sorted(field for field in table.fields if looks_sensitive(field))
        if "get" in table.methods and sensitive_fields:
            findings.append(
                Finding(
                    severity="medium",
                    code="sensitive_fields_readable_in_schema",
                    subject=table.name,
                    message=f"Readable table includes sensitive-looking fields: {', '.join(sensitive_fields)}.",
                )
            )

        risky_filters = sorted(table.row_filters & RISKY_FILTER_FIELDS)
        if risky_filters:
            findings.append(
                Finding(
                    severity="high" if "token" in risky_filters else "medium",
                    code="risky_row_filters",
                    subject=table.name,
                    message=f"Row filters include sensitive fields: {', '.join(risky_filters)}.",
                )
            )

    for rpc in sorted(schema.rpcs.values(), key=lambda item: item.name):
        sensitive_args = sorted(arg for arg in rpc.args if looks_sensitive(arg))
        if sensitive_args:
            findings.append(
                Finding(
                    severity="info",
                    code="rpc_sensitive_args",
                    subject=rpc.name,
                    message=f"RPC accepts or references sensitive-looking args: {', '.join(sensitive_args)}.",
                )
            )

    return findings


def compare_schemas(local: SchemaSnapshot, live: SchemaSnapshot) -> list[Finding]:
    findings: list[Finding] = []

    local_host = normalize_host(local.host)
    live_host = normalize_host(live.host)
    if local_host and live_host and local_host != live_host:
        findings.append(
            Finding(
                severity="medium",
                code="host_mismatch",
                subject=local.source,
                message=f"Local schema host {local.host} does not match live schema host {live.host}.",
            )
        )

    findings.extend(compare_object_sets("table", local.tables, live.tables))
    findings.extend(compare_object_sets("rpc", local.rpcs, live.rpcs))

    for name in sorted(local.tables.keys() & live.tables.keys()):
        local_table = local.tables[name]
        live_table = live.tables[name]

        if local_table.methods != live_table.methods:
            findings.append(
                Finding(
                    severity="medium",
                    code="table_method_mismatch",
                    subject=name,
                    message=diff_message("methods", local_table.methods, live_table.methods),
                )
            )

        if local_table.fields != live_table.fields:
            findings.append(
                Finding(
                    severity="medium",
                    code="table_field_mismatch",
                    subject=name,
                    message=diff_message("fields", local_table.fields, live_table.fields),
                )
            )

        if local_table.row_filters != live_table.row_filters:
            findings.append(
                Finding(
                    severity="low",
                    code="table_filter_mismatch",
                    subject=name,
                    message=diff_message("row filters", local_table.row_filters, live_table.row_filters),
                )
            )

    for name in sorted(local.rpcs.keys() & live.rpcs.keys()):
        local_rpc = local.rpcs[name]
        live_rpc = live.rpcs[name]

        if local_rpc.methods != live_rpc.methods:
            findings.append(
                Finding(
                    severity="medium",
                    code="rpc_method_mismatch",
                    subject=name,
                    message=diff_message("methods", local_rpc.methods, live_rpc.methods),
                )
            )

        if local_rpc.args != live_rpc.args:
            findings.append(
                Finding(
                    severity="low",
                    code="rpc_arg_mismatch",
                    subject=name,
                    message=diff_message("args", local_rpc.args, live_rpc.args),
                )
            )

    return findings


def compare_object_sets(kind: str, local: dict[str, object], live: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    missing_in_live = sorted(local.keys() - live.keys())
    missing_in_local = sorted(live.keys() - local.keys())

    for name in missing_in_live:
        findings.append(
            Finding(
                severity="high",
                code=f"{kind}_missing_in_live",
                subject=name,
                message=f"Present in local schema but missing from live schema {kind} set.",
            )
        )

    for name in missing_in_local:
        findings.append(
            Finding(
                severity="medium",
                code=f"{kind}_missing_in_local",
                subject=name,
                message=f"Present in live schema but missing from local schema {kind} set.",
            )
        )

    return findings


def diff_message(label: str, local_values: set[str], live_values: set[str]) -> str:
    only_local = sorted(local_values - live_values)
    only_live = sorted(live_values - local_values)
    parts: list[str] = []
    if only_local:
        parts.append(f"only in local {label}: {', '.join(only_local)}")
    if only_live:
        parts.append(f"only in live {label}: {', '.join(only_live)}")
    return "; ".join(parts) if parts else f"{label} match"


def normalize_host(host: str | None) -> str | None:
    if not host:
        return None
    return host.removesuffix(":443").lower()
