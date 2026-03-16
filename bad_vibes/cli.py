from __future__ import annotations

import argparse
import json
import socket
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from .compare import ComparisonReport, analyze_schema, compare_schemas
from .discovery import DiscoveryError, discover_supabase
from .schema import SchemaSnapshot, load_schema_file, looks_sensitive
from .supabase import (
    DumpResult,
    FetchError,
    ProbeResult,
    WriteMethodResult,
    WriteProbeResult,
    derive_project_name,
    fetch_live_schema,
    probe_table,
    probe_table_write,
    read_all_rows,
)


@dataclass(slots=True)
class DumpSummary:
    project_name: str
    output_dir: str
    dumped: int
    skipped: int
    results: list[dict[str, object]]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bad-vibes",
        description="Detect risky Supabase data access configurations exposed through vibe-coded web apps.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="Review a local schema file.")
    analyze_parser.add_argument("schema_file", type=Path)
    analyze_parser.add_argument("--format", choices=("text", "json"), default="text")

    discover_parser = subparsers.add_parser(
        "discover",
        help="Fetch a page and scan linked JavaScript for Supabase project refs and API keys.",
    )
    discover_parser.add_argument("url")
    discover_parser.add_argument("--format", choices=("text", "json"), default="text")
    discover_parser.add_argument("--max-scripts", type=int, default=20)
    discover_parser.add_argument("--include-source", action="store_true")
    discover_parser.add_argument("--run-probe", action="store_true")
    discover_parser.add_argument("--test-post", action="store_true")
    discover_parser.add_argument("--probe-timeout", type=int, default=30)
    discover_parser.add_argument("--silent", action="store_true")
    discover_parser.add_argument("--dump", action="store_true", default=False)
    discover_parser.add_argument("--output-dir", default="bv_dumps")

    validate_parser = subparsers.add_parser(
        "validate",
        help="Compare a local schema file against a live Supabase project or another schema file.",
    )
    validate_parser.add_argument("schema_file", type=Path)
    validate_target_group = validate_parser.add_mutually_exclusive_group()
    validate_target_group.add_argument("--project-ref")
    validate_target_group.add_argument("--project-url")
    validate_parser.add_argument("--api-key")
    validate_parser.add_argument("--live-schema", type=Path)
    validate_parser.add_argument("--probe-live", action="store_true")
    validate_parser.add_argument("--probe-timeout", type=int, default=30)
    validate_parser.add_argument("--format", choices=("text", "json"), default="text")

    probe_parser = subparsers.add_parser(
        "probe",
        help="Probe live table endpoints and report whether data is actually readable.",
    )
    probe_parser.add_argument("schema_file", type=Path, nargs="?")
    probe_target_group = probe_parser.add_mutually_exclusive_group(required=True)
    probe_target_group.add_argument("--project-ref")
    probe_target_group.add_argument("--project-url")
    probe_parser.add_argument("--api-key")
    probe_parser.add_argument("--format", choices=("text", "json"), default="text")
    probe_parser.add_argument("--table")
    probe_parser.add_argument("--limit", type=int, default=1)
    probe_parser.add_argument("--probe-timeout", type=int, default=30)
    probe_parser.add_argument("--dump", action="store_true", default=False)
    probe_parser.add_argument("--output-dir", default="bv_dumps")

    access_probe_parser = subparsers.add_parser(
        "probe-access",
        help="Run read and safe write probes together and print a simple access matrix.",
    )
    access_probe_parser.add_argument("schema_file", type=Path, nargs="?")
    access_target_group = access_probe_parser.add_mutually_exclusive_group(required=True)
    access_target_group.add_argument("--project-ref")
    access_target_group.add_argument("--project-url")
    access_probe_parser.add_argument("--api-key")
    access_probe_parser.add_argument("--format", choices=("text", "json"), default="text")
    access_probe_parser.add_argument("--table")
    access_probe_parser.add_argument("--limit", type=int, default=1)
    access_probe_parser.add_argument("--test-post", action="store_true")
    access_probe_parser.add_argument("--probe-timeout", type=int, default=30)
    access_probe_parser.add_argument("--dump", action="store_true", default=False)
    access_probe_parser.add_argument("--output-dir", default="bv_dumps")

    write_probe_parser = subparsers.add_parser(
        "probe-write",
        help="Probe live PATCH and DELETE permissions non-destructively, and mark POST as not safely tested.",
    )
    write_probe_parser.add_argument("schema_file", type=Path, nargs="?")
    write_target_group = write_probe_parser.add_mutually_exclusive_group(required=True)
    write_target_group.add_argument("--project-ref")
    write_target_group.add_argument("--project-url")
    write_probe_parser.add_argument("--api-key")
    write_probe_parser.add_argument("--format", choices=("text", "json"), default="text")
    write_probe_parser.add_argument("--table")
    write_probe_parser.add_argument("--test-post", action="store_true")
    write_probe_parser.add_argument("--probe-timeout", type=int, default=30)
    write_probe_parser.add_argument("--dump", action="store_true", default=False)
    write_probe_parser.add_argument("--output-dir", default="bv_dumps")

    dump_parser = subparsers.add_parser(
        "dump",
        help="Dump all rows from remote Supabase tables to local JSON files.",
    )
    dump_target_group = dump_parser.add_mutually_exclusive_group(required=True)
    dump_target_group.add_argument("--project-ref")
    dump_target_group.add_argument("--project-url")
    dump_parser.add_argument("--api-key", required=True)
    dump_parser.add_argument("--output-dir", default="bv_dumps")
    dump_parser.add_argument("--table")
    dump_parser.add_argument("--timeout", type=int, default=30)
    dump_parser.add_argument("--format", choices=("text", "json"), default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "discover":
        try:
            report = discover_supabase(url=args.url, max_scripts=args.max_scripts)
        except DiscoveryError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        probe_runs = []
        if args.run_probe:
            try:
                probe_runs = run_discovered_probes(report, test_post=args.test_post, timeout_seconds=args.probe_timeout, silent=args.silent)
            except (DiscoveryError, FetchError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

        emit_discovery_report(
            report,
            args.format,
            include_source=args.include_source,
            probe_runs=probe_runs,
        )

        if args.dump:
            if not args.run_probe:
                print("warning: --dump requires --run-probe to identify projects; skipping dump", file=sys.stderr)
            else:
                seen: set[tuple[str, str]] = set()
                for probe_run in probe_runs:
                    project_ref = probe_run["project_ref"]
                    api_key_val = None
                    # Find the api_key from the original findings
                    for finding in report.findings:
                        if finding.project_ref == project_ref:
                            api_key_val = finding.api_key
                            break
                    if api_key_val is None:
                        continue
                    key = (project_ref, api_key_val)
                    if key in seen:
                        continue
                    seen.add(key)
                    tables = [row["table"] for row in probe_run["matrix"]]
                    run_dump(
                        project_ref=project_ref,
                        api_key=api_key_val,
                        tables=tables,
                        output_dir=args.output_dir,
                        timeout=args.probe_timeout,
                    )

        return 0

    if args.command == "analyze":
        schema = load_schema_file(args.schema_file)
        findings = analyze_schema(schema)
        report = ComparisonReport(local_source=schema.source, live_source=None, findings=findings)
        emit_report(report, args.format, local_schema=schema)
        return 0

    if args.command == "dump":
        return cmd_dump(args)

    if args.command == "probe":
        schema = resolve_live_schema(args)
        tables = [args.table] if args.table else sorted(schema.tables.keys())
        results: list = []
        for table in tables:
            print(f"Probing read access: {table}...", file=sys.stderr)
            try:
                results.append(probe_table(
                    project_ref=args.project_ref,
                    project_url=args.project_url,
                    api_key=args.api_key,
                    table=table,
                    limit=args.limit,
                    timeout_seconds=args.probe_timeout,
                ))
            except (FetchError, socket.timeout) as exc:
                print(f"error probing {table}: {exc}", file=sys.stderr)
                results.append(ProbeResult(
                    table=table, url="", reachable=False, data_accessible=False,
                    status_code=0, row_count=None, rows_returned=None, note=str(exc),
                ))

        emit_probe_results(results, args.format, schema=schema)
        if args.dump:
            run_dump(
                project_ref=args.project_ref,
                project_url=args.project_url,
                api_key=args.api_key,
                tables=tables,
                output_dir=args.output_dir,
                timeout=args.probe_timeout,
            )
        return 0

    if args.command == "probe-access":
        schema = resolve_live_schema(args)
        table_names = [args.table] if args.table else sorted(schema.tables.keys())
        read_results: list = []
        for table_name in table_names:
            print(f"Probing read access: {table_name}...", file=sys.stderr)
            try:
                read_results.append(probe_table(
                    project_ref=args.project_ref,
                    project_url=args.project_url,
                    api_key=args.api_key,
                    table=table_name,
                    limit=args.limit,
                    timeout_seconds=args.probe_timeout,
                ))
            except (FetchError, socket.timeout) as exc:
                print(f"error probing {table_name}: {exc}", file=sys.stderr)
                read_results.append(ProbeResult(
                    table=table_name, url="", reachable=False, data_accessible=False,
                    status_code=0, row_count=None, rows_returned=None, note=str(exc),
                ))
        write_results: list = []
        for table_name in table_names:
            print(f"Probing write access: {table_name}...", file=sys.stderr)
            try:
                write_results.append(probe_table_write(
                    project_ref=args.project_ref,
                    project_url=args.project_url,
                    api_key=args.api_key,
                    table=schema.tables[table_name],
                    test_post=args.test_post,
                    timeout_seconds=args.probe_timeout,
                ))
            except (FetchError, socket.timeout) as exc:
                print(f"error probing write for {table_name}: {exc}", file=sys.stderr)
                write_results.append(WriteProbeResult(
                    table=table_name,
                    patch=WriteMethodResult("patch", False, False, None, None, None, str(exc)),
                    delete=WriteMethodResult("delete", False, False, None, None, None, str(exc)),
                    post=WriteMethodResult("post", False, False, None, None, None, str(exc)),
                ))

        emit_access_probe_results(schema, read_results, write_results, args.format)
        if args.dump:
            run_dump(
                project_ref=args.project_ref,
                project_url=args.project_url,
                api_key=args.api_key,
                tables=table_names,
                output_dir=args.output_dir,
                timeout=args.probe_timeout,
            )
        return 0

    if args.command == "probe-write":
        schema = resolve_live_schema(args)
        table_names = [args.table] if args.table else sorted(schema.tables.keys())
        results: list = []
        for table_name in table_names:
            print(f"Probing write access: {table_name}...", file=sys.stderr)
            try:
                results.append(probe_table_write(
                    project_ref=args.project_ref,
                    project_url=args.project_url,
                    api_key=args.api_key,
                    table=schema.tables[table_name],
                    test_post=args.test_post,
                    timeout_seconds=args.probe_timeout,
                ))
            except (FetchError, socket.timeout) as exc:
                print(f"error probing write for {table_name}: {exc}", file=sys.stderr)
                results.append(WriteProbeResult(
                    table=table_name,
                    patch=WriteMethodResult("patch", False, False, None, None, None, str(exc)),
                    delete=WriteMethodResult("delete", False, False, None, None, None, str(exc)),
                    post=WriteMethodResult("post", False, False, None, None, None, str(exc)),
                ))

        emit_write_probe_results(results, args.format)
        if args.dump:
            run_dump(
                project_ref=args.project_ref,
                project_url=args.project_url,
                api_key=args.api_key,
                tables=table_names,
                output_dir=args.output_dir,
                timeout=args.probe_timeout,
            )
        return 0

    local_schema = load_schema_file(args.schema_file)

    has_live_target = bool(args.project_ref or args.project_url)
    if has_live_target == bool(args.live_schema):
        parser.error("validate requires exactly one live source: --project-ref/--project-url or --live-schema")
    if has_live_target and not args.api_key:
        parser.error("--api-key is required when using --project-ref or --project-url")

    try:
        live_schema = (
            fetch_live_schema(project_ref=args.project_ref, project_url=args.project_url, api_key=args.api_key, timeout_seconds=args.probe_timeout)
            if has_live_target
            else load_schema_file(args.live_schema)
        )
    except (FetchError, socket.timeout) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = analyze_schema(local_schema)
    findings.extend(compare_schemas(local_schema, live_schema))
    probe_results = None
    if has_live_target and args.probe_live:
        probe_results = []
        for table in sorted(local_schema.tables.keys()):
            print(f"Probing read access: {table}...", file=sys.stderr)
            try:
                probe_results.append(probe_table(
                    project_ref=args.project_ref,
                    project_url=args.project_url,
                    api_key=args.api_key,
                    table=table,
                    timeout_seconds=args.probe_timeout,
                ))
            except (FetchError, socket.timeout) as exc:
                print(f"error probing {table}: {exc}", file=sys.stderr)
                probe_results.append(ProbeResult(
                    table=table, url="", reachable=False, data_accessible=False,
                    status_code=0, row_count=None, rows_returned=None, note=str(exc),
                ))
    report = ComparisonReport(
        local_source=local_schema.source,
        live_source=live_schema.source,
        findings=findings,
    )
    emit_report(report, args.format, local_schema=local_schema, live_schema=live_schema, probe_results=probe_results)
    return 0


def run_dump(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
    api_key: str,
    tables: list[str],
    output_dir: str = ".",
    timeout: int = 30,
) -> DumpSummary:
    """Dump all given tables to JSON files. Returns a summary; never raises."""
    project_name = derive_project_name(
        project_ref=project_ref, project_url=project_url
    )

    out_path = Path(output_dir)
    try:
        out_path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"warning: cannot create output directory {output_dir}: {exc}", file=sys.stderr)
        return DumpSummary(
            project_name=project_name,
            output_dir=output_dir,
            dumped=0,
            skipped=len(tables),
            results=[{"table": t, "row_count": 0, "file": None, "error": str(exc)} for t in tables],
        )
    dumped = 0
    skipped = 0
    results: list[dict[str, object]] = []

    for table in tables:
        try:
            print(f"Dumping: {table}...", file=sys.stderr)

            result = read_all_rows(
                project_ref=project_ref,
                project_url=project_url,
                api_key=api_key,
                table=table,
                timeout_seconds=timeout,
            )

            if result.error is not None:
                print(f"warning: {table}: {result.error}", file=sys.stderr)
                skipped += 1
                results.append({"table": table, "row_count": 0, "file": None, "error": result.error})
                continue

            file_path = out_path / f"{project_name}.{table}.json"
            try:
                file_path.write_text(
                    json.dumps(result.rows, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
            except OSError as exc:
                print(f"warning: {table}: {exc}", file=sys.stderr)
                skipped += 1
                results.append({"table": table, "row_count": 0, "file": None, "error": str(exc)})
                continue

            dumped += 1
            print(f"Dumped: {table} ({result.row_count} rows) -> {file_path}", file=sys.stderr)
            results.append({"table": table, "row_count": result.row_count, "file": str(file_path), "error": None})
        except Exception as exc:  # noqa: BLE001
            print(f"warning: {table}: {exc}", file=sys.stderr)
            skipped += 1
            results.append({"table": table, "row_count": 0, "file": None, "error": str(exc)})

    print(f"Summary: {dumped} tables dumped, {skipped} tables skipped", file=sys.stderr)

    return DumpSummary(
        project_name=project_name,
        output_dir=output_dir,
        dumped=dumped,
        skipped=skipped,
        results=results,
    )


def cmd_dump(args) -> int:
    """Dump all rows from remote Supabase tables to local JSON files."""
    if args.table:
        tables = [args.table]
    else:
        try:
            schema = fetch_live_schema(
                project_ref=args.project_ref,
                project_url=args.project_url,
                api_key=args.api_key,
                timeout_seconds=args.timeout,
            )
            tables = sorted(schema.tables.keys())
        except (FetchError, socket.timeout) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    summary = run_dump(
        project_ref=args.project_ref,
        project_url=args.project_url,
        api_key=args.api_key,
        tables=tables,
        output_dir=args.output_dir,
        timeout=args.timeout,
    )

    if args.format == "json":
        payload = {
            "project_name": summary.project_name,
            "output_dir": summary.output_dir,
            "tables_dumped": summary.dumped,
            "tables_skipped": summary.skipped,
            "results": summary.results,
        }
        print(json.dumps(payload, indent=2))

    return 0


def resolve_live_schema(args) -> SchemaSnapshot:
    timeout = getattr(args, "probe_timeout", 30)
    if args.schema_file:
        return load_schema_file(args.schema_file)
    try:
        return fetch_live_schema(project_ref=args.project_ref, project_url=args.project_url, api_key=args.api_key, timeout_seconds=timeout)
    except (FetchError, socket.timeout) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def emit_discovery_report(report, output_format: str, *, include_source: bool, probe_runs: list | None = None) -> None:
    if output_format == "json":
        payload = report.to_dict()
        if probe_runs:
            payload["probe_runs"] = probe_runs
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    print("Discovery report")
    print(f"- URL scanned: {report.url}")
    print(f"- Script assets scanned: {report.assets_scanned}")
    print(f"- Findings: {len(report.findings)}")
    if report.skipped_scripts:
        print(f"- Skipped scripts: {len(report.skipped_scripts)}")
    if probe_runs is not None:
        print(f"- Automatic probes run: {len(probe_runs)}")
    print()

    if not report.findings:
        print("No Supabase project refs or API keys were detected in the fetched scripts.")
        if report.skipped_scripts:
            print("Note: some scripts were skipped (see below). The absence of findings may be due to skipped scripts.")
            print()
            print("Skipped scripts")
            for skipped in report.skipped_scripts:
                print(f"- {skipped.url}: {skipped.reason}")
        return

    print("Findings")
    for index, finding in enumerate(report.findings, start=1):
        print(f"{index}. indicator={finding.indicator} confidence={finding.confidence}")
        print(f"   project_ref: {finding.project_ref or '-'}")
        print(f"   project_url: {finding.project_url or '-'}")
        print(f"   api_key: {mask_key(finding.api_key)}")
        print(f"   source: {finding.source_kind} {finding.source}")
        if include_source:
            print(f"   snippet: {finding.snippet}")
        if finding.project_ref and finding.api_key:
            print(
                "   next_step: "
                f"bash bad-vibes.sh probe-access --project-ref {finding.project_ref} --api-key \"{finding.api_key}\""
            )
            print(
                f"   supabase_url: https://{finding.project_ref}.supabase.co/rest/v1/?apikey={finding.api_key}"
            )

    if probe_runs:
        print()
        print("Automatic probe results")
        for probe_run in probe_runs:
            print(f"- project_ref: {probe_run['project_ref']}")
            print_access_matrix(probe_run["matrix"])
            print()

    if report.skipped_scripts:
        print()
        print("Skipped scripts")
        for skipped in report.skipped_scripts:
            print(f"- {skipped.url}: {skipped.reason}")


def mask_key(value: str | None) -> str:
    if not value:
        return "-"
    if len(value) <= 16:
        return value
    return f"{value[:10]}...{value[-6:]}"


def emit_progress(message: str, *, silent: bool) -> None:
    if not silent:
        print(message, file=sys.stderr)


def run_discovered_probes(report, *, test_post: bool, timeout_seconds: int = 30, silent: bool = False) -> list[dict[str, object]]:
    probe_runs: list[dict[str, object]] = []
    seen_targets: set[tuple[str, str]] = set()
    for finding in report.findings:
        if not finding.project_ref or not finding.api_key:
            continue
        target = (finding.project_ref, finding.api_key)
        if target in seen_targets:
            continue
        seen_targets.add(target)

        emit_progress(f"Fetching schema for {finding.project_ref}...", silent=silent)
        try:
            schema = fetch_live_schema(project_ref=finding.project_ref, api_key=finding.api_key, timeout_seconds=timeout_seconds)
        except (FetchError, socket.timeout) as exc:
            print(f"error fetching schema for {finding.project_ref}: {exc}", file=sys.stderr)
            continue

        table_names = sorted(schema.tables.keys())

        read_results: list[ProbeResult] = []
        for table_name in table_names:
            emit_progress(f"Probing read access: {table_name}...", silent=silent)
            try:
                result = probe_table(
                    project_ref=finding.project_ref,
                    api_key=finding.api_key,
                    table=table_name,
                    timeout_seconds=timeout_seconds,
                )
                read_results.append(result)
            except (FetchError, socket.timeout) as exc:
                print(f"error probing {table_name}: {exc}", file=sys.stderr)
                read_results.append(ProbeResult(
                    table=table_name, url="", reachable=False, data_accessible=False,
                    status_code=0, row_count=None, rows_returned=None,
                    note=str(exc),
                ))

        write_results: list[WriteProbeResult] = []
        for table_name in table_names:
            emit_progress(f"Probing write access: {table_name}...", silent=silent)
            try:
                result = probe_table_write(
                    project_ref=finding.project_ref,
                    api_key=finding.api_key,
                    table=schema.tables[table_name],
                    test_post=test_post,
                    timeout_seconds=timeout_seconds,
                )
                write_results.append(result)
            except (FetchError, socket.timeout) as exc:
                print(f"error probing write for {table_name}: {exc}", file=sys.stderr)
                write_results.append(WriteProbeResult(
                    table=table_name,
                    patch=WriteMethodResult("patch", False, False, None, None, None, str(exc)),
                    delete=WriteMethodResult("delete", False, False, None, None, None, str(exc)),
                    post=WriteMethodResult("post", False, False, None, None, None, str(exc)),
                ))

        matrix = build_access_rows(schema=schema, read_results=read_results, write_results=write_results)
        probe_runs.append(
            {
                "project_ref": finding.project_ref,
                "project_url": finding.project_url,
                "summary": build_access_summary(matrix),
                "matrix": matrix,
            }
        )
    return probe_runs


def emit_report(
    report: ComparisonReport,
    output_format: str,
    *,
    local_schema: SchemaSnapshot,
    live_schema: SchemaSnapshot | None = None,
    probe_results: list | None = None,
) -> None:
    if output_format == "json":
        payload = report.to_dict()
        payload["summary"] = build_summary(local_schema, live_schema, probe_results)
        payload["matrix"] = build_exposure_rows(local_schema, probe_results)
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    summary = build_summary(local_schema, live_schema, probe_results)
    print(f"Schema file: {report.local_source}")
    if report.live_source:
        print(f"Compared against: {report.live_source}")
    print(f"Tables in schema: {summary['table_count']}")
    print(f"RPCs in schema: {summary['rpc_count']}")
    print()
    print("What is actually exposed")
    print(f"- Schema/API surface exposed: {summary['schema_surface_exposed']}")
    print(f"- Live data exposure checked: {summary['live_probe_checked']}")
    print(f"- Tables with rows actually readable now: {summary['tables_with_live_rows']}")
    print(f"- Tables reachable but empty: {summary['tables_reachable_but_empty']}")
    print(f"- Tables denied or unreachable: {summary['tables_denied_or_unreachable']}")
    print()
    print("Table-by-table matrix")
    print_table_matrix(build_exposure_rows(local_schema, probe_results))
    print()
    print("How to read this")
    print("- `Schema exposed` means the endpoint and fields appear in the OpenAPI schema.")
    print("- `Live status` is based on an actual GET probe only when you run with `probe` or `validate --probe-live`.")
    print("- `Data accessible` means the probe returned at least one row, not just that the endpoint exists.")
    print()
    print("Schema-only concerns")
    if not report.findings:
        print("- No schema-level concerns found.")
        return

    for line in summarize_findings(report.findings):
        print(f"- {line}")


def emit_probe_results(results: list, output_format: str, *, schema: SchemaSnapshot) -> None:
    access_rows = build_access_rows(schema=schema, read_results=results, write_results=None)
    if output_format == "json":
        payload = {
            "summary": build_summary(schema, None, results),
            "matrix": access_rows,
            "probe_results": [asdict(result) for result in results],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    summary = build_summary(schema, None, results)
    print("Live read probe")
    print(f"- Tables checked: {summary['table_count']}")
    print(f"- Readable now: {summary['tables_with_live_rows']}")
    print(f"- Reachable but empty: {summary['tables_reachable_but_empty']}")
    print(f"- Denied or unreachable: {summary['tables_denied_or_unreachable']}")
    print()
    print_access_matrix(access_rows)
    print()
    print("Legend")
    print("- `readable=yes` means a live GET probe returned at least one row.")
    print("- `writable`/`updateable`/`deletable` are `unknown` in this command because write probes were not run.")


def emit_write_probe_results(results: list, output_format: str) -> None:
    access_rows = build_access_rows(schema=None, read_results=None, write_results=results)
    if output_format == "json":
        payload = {
            "summary": build_write_summary(results),
            "matrix": access_rows,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    summary = build_write_summary(results)
    print("Live write-permission probe")
    print(f"- Tables checked: {summary['tables_checked']}")
    print(f"- PATCH accepted as no-op: {summary['patch_accepted_noop']}")
    print(f"- DELETE accepted as no-op: {summary['delete_accepted_noop']}")
    print(f"- PATCH denied: {summary['patch_denied']}")
    print(f"- DELETE denied: {summary['delete_denied']}")
    print(f"- POST safely confirmed: {summary['post_safely_confirmed']}")
    print()
    print("How to read this")
    print("- `accepted no-op` means the API accepted the write-shaped request, but no row was changed.")
    print("- `denied` means the key could not use that method successfully.")
    print("- `POST` is only tested when you pass `--test-post`.")
    print()
    print_access_matrix(access_rows)
    print()
    print("Legend")
    print("- `updateable=yes` means a safe no-op PATCH probe was accepted.")
    print("- `deletable=yes` means a safe no-op DELETE probe was accepted.")
    print("- `writable=yes` means a real insert probe succeeded and cleanup succeeded.")
    print("- `writable=no` means the insert probe was clearly denied.")
    print("- `writable=unknown` means POST was not tested or the result was inconclusive.")


def emit_access_probe_results(schema: SchemaSnapshot, read_results: list, write_results: list, output_format: str) -> None:
    access_rows = build_access_rows(schema=schema, read_results=read_results, write_results=write_results)
    if output_format == "json":
        payload = {
            "summary": build_access_summary(access_rows),
            "matrix": access_rows,
            "read_probe_results": [asdict(result) for result in read_results],
            "write_probe_results": [asdict(result) for result in write_results],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return

    summary = build_access_summary(access_rows)
    print("Live access probe")
    print(f"- Tables checked: {summary['tables_checked']}")
    print(f"- Readable now: {summary['readable_yes']}")
    print(f"- Writable now: {summary['writable_yes']}")
    print(f"- Updateable now: {summary['updateable_yes']}")
    print(f"- Deletable now: {summary['deletable_yes']}")
    print()
    print_access_matrix(access_rows)
    print()
    print("Legend")
    print("- `schema=yes` means the table is present in the OpenAPI schema.")
    print("- `readable=yes` means a live GET probe returned at least one row.")
    print("- `writable=yes` means a real insert probe succeeded and cleanup succeeded.")
    print("- `writable=no` means the insert probe was clearly denied.")
    print("- `writable=unknown` means POST was not tested or the result was inconclusive.")
    print("- `updateable=yes` means a safe no-op PATCH probe was accepted.")
    print("- `deletable=yes` means a safe no-op DELETE probe was accepted.")


def build_summary(local_schema: SchemaSnapshot, live_schema: SchemaSnapshot | None, probe_results: list | None) -> dict[str, object]:
    reachable_empty = 0
    reachable_with_rows = 0
    denied_or_unreachable = 0
    if probe_results:
        for result in probe_results:
            if result.reachable and result.data_accessible:
                reachable_with_rows += 1
            elif result.reachable:
                reachable_empty += 1
            else:
                denied_or_unreachable += 1

    return {
        "table_count": len(local_schema.tables),
        "rpc_count": len(local_schema.rpcs),
        "schema_surface_exposed": "yes" if local_schema.host else "unknown",
        "live_probe_checked": "yes" if probe_results is not None else "no",
        "tables_with_live_rows": reachable_with_rows if probe_results is not None else "not checked",
        "tables_reachable_but_empty": reachable_empty if probe_results is not None else "not checked",
        "tables_denied_or_unreachable": denied_or_unreachable if probe_results is not None else "not checked",
        "live_schema_compared": live_schema is not None,
    }


def build_exposure_rows(schema: SchemaSnapshot, probe_results: list | None) -> list[dict[str, object]]:
    probe_by_table = {result.table: result for result in probe_results or []}
    rows: list[dict[str, object]] = []
    for table_name in sorted(schema.tables.keys()):
        table = schema.tables[table_name]
        sensitive_fields = sorted(field for field in table.fields if looks_sensitive(field))
        risky_filters = sorted(field for field in table.row_filters if looks_sensitive(field))
        result = probe_by_table.get(table_name)
        live_status = "not checked"
        data_accessible: str | bool = "not checked"
        row_count: int | str = "-"
        note = "schema only"
        if result is not None:
            if result.reachable and result.data_accessible:
                live_status = "reachable with rows"
            elif result.reachable:
                live_status = "reachable but empty"
            else:
                live_status = "denied or unreachable"
            data_accessible = result.data_accessible
            row_count = result.row_count if result.row_count is not None else "-"
            note = result.note

        rows.append(
            {
                "table": table_name,
                "endpoint": f"/rest/v1/{table_name}",
                "schema_exposed": True,
                "read_method": "get" in table.methods,
                "write_methods": sorted(table.methods & {"post", "patch", "delete"}),
                "sensitive_fields": sensitive_fields,
                "risky_filters": risky_filters,
                "live_status": live_status,
                "data_accessible": data_accessible,
                "row_count": row_count,
                "note": note,
            }
        )
    return rows


def print_table_matrix(rows: list[dict[str, object]]) -> None:
    headers = [
        ("table", 20),
        ("endpoint", 32),
        ("schema_exposed", 14),
        ("data_accessible", 15),
        ("live_status", 22),
        ("row_count", 9),
        ("write_methods", 20),
        ("sensitive_fields", 28),
        ("note", 0),
    ]
    line = " ".join(title.ljust(width) if width else title for title, width in headers)
    print(line)
    print("-" * len(line))
    for row in rows:
        values = [
            str(row["table"])[:20].ljust(20),
            str(row["endpoint"])[:32].ljust(32),
            yes_no(bool(row["schema_exposed"])).ljust(14),
            display_accessible(row["data_accessible"]).ljust(15),
            str(row["live_status"])[:22].ljust(22),
            str(row["row_count"]).ljust(9),
            ",".join(row["write_methods"])[:20].ljust(20),
            ",".join(row["sensitive_fields"])[:28].ljust(28),
            str(row["note"]),
        ]
        print(" ".join(values))


def summarize_findings(findings: list) -> list[str]:
    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    lines: list[str] = []
    for finding in sorted(findings, key=lambda item: (severity_order.get(item.severity, 99), item.code, item.subject)):
        if finding.code == "risky_row_filters":
            lines.append(f"`{finding.subject}` allows filtering on sensitive fields in the schema: {finding.message.removeprefix('Row filters include sensitive fields: ').rstrip('.')}")
        elif finding.code == "sensitive_fields_readable_in_schema":
            lines.append(f"`{finding.subject}` includes sensitive-looking fields in the readable schema: {finding.message.removeprefix('Readable table includes sensitive-looking fields: ').rstrip('.')}")
        elif finding.code == "broad_write_surface":
            lines.append(f"`{finding.subject}` advertises multiple write methods in the schema: {finding.message.removeprefix('Table exposes multiple write methods: ').rstrip('.')}")
        elif finding.code == "auth_not_documented":
            lines.append("The OpenAPI file does not describe auth requirements explicitly.")
        elif finding.code == "live_host_exposed":
            lines.append(f"The schema references a live host: `{finding.subject}`.")
        else:
            lines.append(f"{finding.subject}: {finding.message}")
    return lines


def yes_no(value: bool) -> str:
    return "yes" if value else "no"


def display_accessible(value: object) -> str:
    if value == "not checked":
        return "not checked"
    if isinstance(value, bool):
        return yes_no(value)
    return str(value)


def build_write_summary(results: list) -> dict[str, int]:
    patch_accepted = 0
    delete_accepted = 0
    patch_denied = 0
    delete_denied = 0
    post_confirmed = 0
    for result in results:
        if result.patch.request_accepted is True:
            patch_accepted += 1
        elif result.patch.supported and result.patch.request_accepted is False:
            patch_denied += 1
        if result.delete.request_accepted is True:
            delete_accepted += 1
        elif result.delete.supported and result.delete.request_accepted is False:
            delete_denied += 1
        if result.post.actual_write_confirmed is True:
            post_confirmed += 1
    return {
        "tables_checked": len(results),
        "patch_accepted_noop": patch_accepted,
        "delete_accepted_noop": delete_accepted,
        "patch_denied": patch_denied,
        "delete_denied": delete_denied,
        "post_safely_confirmed": post_confirmed,
    }


def build_write_row(result) -> dict[str, object]:
    return {
        "table": result.table,
        "patch": format_write_method_result(result.patch),
        "patch_status": result.patch.status_code or "-",
        "delete": format_write_method_result(result.delete),
        "delete_status": result.delete.status_code or "-",
        "post": format_write_method_result(result.post),
        "post_status": result.post.status_code or "-",
        "notes": "; ".join(
            filter(
                None,
                [
                    f"PATCH: {result.patch.note}" if result.patch.note else "",
                    f"DELETE: {result.delete.note}" if result.delete.note else "",
                    f"POST: {result.post.note}" if result.post.note else "",
                ],
            )
        ),
    }


def format_write_method_result(result) -> str:
    if not result.supported:
        return "not in schema"
    if not result.safely_tested:
        return "not safely tested"
    if result.request_accepted:
        return "accepted no-op"
    return "denied"


def print_write_table_matrix(rows: list[dict[str, object]]) -> None:
    headers = [
        ("table", 20),
        ("patch", 17),
        ("patch_status", 12),
        ("delete", 17),
        ("delete_status", 13),
        ("post", 18),
        ("note", 0),
    ]
    line = " ".join(title.ljust(width) if width else title for title, width in headers)
    print(line)
    print("-" * len(line))
    for row in rows:
        values = [
            str(row["table"])[:20].ljust(20),
            str(row["patch"])[:17].ljust(17),
            str(row["patch_status"]).ljust(12),
            str(row["delete"])[:17].ljust(17),
            str(row["delete_status"]).ljust(13),
            str(row["post"])[:18].ljust(18),
            str(row["notes"]),
        ]
        print(" ".join(values))


def build_access_rows(schema: SchemaSnapshot | None, read_results: list | None, write_results: list | None) -> list[dict[str, object]]:
    table_names = set()
    if schema is not None:
        table_names.update(schema.tables.keys())
    if read_results:
        table_names.update(result.table for result in read_results)
    if write_results:
        table_names.update(result.table for result in write_results)

    read_by_table = {result.table: result for result in read_results or []}
    write_by_table = {result.table: result for result in write_results or []}
    rows: list[dict[str, object]] = []
    for table_name in sorted(table_names):
        read_result = read_by_table.get(table_name)
        write_result = write_by_table.get(table_name)
        table_in_schema = schema is None or table_name in schema.tables

        readable = "unknown"
        if read_result is not None:
            readable = "yes" if read_result.data_accessible else "no"

        writable = "unknown"
        updateable = "unknown"
        deletable = "unknown"
        if write_result is not None:
            writable = method_access_value(write_result.post)
            updateable = method_access_value(write_result.patch)
            deletable = method_access_value(write_result.delete)

        rows.append(
            {
                "table": table_name,
                "schema": "yes" if table_in_schema else "no",
                "readable": readable,
                "writable": writable,
                "updateable": updateable,
                "deletable": deletable,
            }
        )
    return rows


def method_access_value(result) -> str:
    if result is None:
        return "unknown"
    if not result.supported:
        return "no"
    if not result.safely_tested:
        return "unknown"
    if result.actual_write_confirmed is True:
        return "yes"
    if result.request_accepted is False and result.actual_write_confirmed is False:
        return "no"
    if result.request_accepted is True:
        return "yes"
    return "unknown"


def build_access_summary(rows: list[dict[str, object]]) -> dict[str, int]:
    return {
        "tables_checked": len(rows),
        "readable_yes": sum(1 for row in rows if row["readable"] == "yes"),
        "writable_yes": sum(1 for row in rows if row["writable"] == "yes"),
        "updateable_yes": sum(1 for row in rows if row["updateable"] == "yes"),
        "deletable_yes": sum(1 for row in rows if row["deletable"] == "yes"),
    }


def print_access_matrix(rows: list[dict[str, object]]) -> None:
    headers = [
        ("table", 20),
        ("schema", 8),
        ("readable", 10),
        ("writable", 10),
        ("updateable", 12),
        ("deletable", 11),
    ]
    line = " ".join(title.ljust(width) for title, width in headers)
    print(line)
    print("-" * len(line))
    for row in rows:
        values = [
            str(row["table"])[:20].ljust(20),
            str(row["schema"]).ljust(8),
            str(row["readable"]).ljust(10),
            str(row["writable"]).ljust(10),
            str(row["updateable"]).ljust(12),
            str(row["deletable"]).ljust(11),
        ]
        print(" ".join(values))


if __name__ == "__main__":
    raise SystemExit(main())
