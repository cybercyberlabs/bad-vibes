from __future__ import annotations

import json
import re
import socket
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlparse
from urllib.request import Request, urlopen

from .schema import SchemaSnapshot, TableDef, parse_schema


@contextmanager
def timed_urlopen(request: Request, timeout_seconds: int):
    """Context manager that enforces a socket-level default timeout around urlopen.

    This ensures DNS resolution and connection establishment are also bounded
    by the timeout, not just the data-transfer phase.
    """
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout_seconds)
        with urlopen(request, timeout=timeout_seconds) as response:
            yield response
    finally:
        socket.setdefaulttimeout(old_timeout)


class FetchError(RuntimeError):
    """Raised when the live schema cannot be retrieved."""


PROJECT_REF_RE = re.compile(r"^[a-z0-9-]+$")


@dataclass(slots=True)
class ProbeResult:
    table: str
    url: str
    reachable: bool
    data_accessible: bool
    status_code: int
    row_count: int | None
    rows_returned: int | None
    note: str


@dataclass(slots=True)
class WriteMethodResult:
    method: str
    supported: bool
    safely_tested: bool
    request_accepted: bool | None
    actual_write_confirmed: bool | None
    status_code: int | None
    note: str


@dataclass(slots=True)
class WriteProbeResult:
    table: str
    patch: WriteMethodResult
    delete: WriteMethodResult
    post: WriteMethodResult


@dataclass(slots=True)
class DumpResult:
    table: str
    rows: list[dict[str, Any]]
    row_count: int
    error: str | None


def derive_project_name(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
) -> str:
    """Return the project ref identifier for use in filenames.

    If project_ref is given, returns it directly.
    If project_url is given, extracts the subdomain before `.supabase.co`.
    Falls back to the full netloc if the URL doesn't match the `.supabase.co` pattern.
    """
    if project_ref:
        return project_ref.strip().lower()
    if project_url:
        if "://" not in project_url:
            project_url = f"https://{project_url}"
        parsed = urlparse(project_url)
        netloc = parsed.netloc or parsed.path
        if netloc.endswith(".supabase.co"):
            return netloc[: -len(".supabase.co")]
        return netloc
    raise FetchError("Provide exactly one of project_ref or project_url.")

def read_all_rows(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
    api_key: str | None,
    table: str,
    timeout_seconds: int = 30,
    page_size: int = 1000,
) -> DumpResult:
    """Paginate through all rows of a table via GET /rest/v1/<table>?select=*."""
    base_url, resolved_api_key = extract_api_key(
        project_ref=project_ref, project_url=project_url, api_key=api_key
    )
    if not resolved_api_key:
        return DumpResult(table=table, rows=[], row_count=0, error="API key is required")

    url = f"{base_url}/rest/v1/{quote(table)}?select=*"
    all_rows: list[dict[str, Any]] = []
    offset = 0
    total: int | None = None

    while True:
        request = Request(
            url=url,
            headers={
                "Accept": "application/json",
                "apikey": resolved_api_key,
                "Authorization": f"Bearer {resolved_api_key}",
                "Prefer": "count=exact",
                "Range-Unit": "items",
                "Range": f"{offset}-{offset + page_size - 1}",
            },
            method="GET",
        )

        try:
            with timed_urlopen(request, timeout_seconds) as response:
                body = response.read().decode("utf-8")
                page_rows = json.loads(body) if body else []
                if not isinstance(page_rows, list):
                    page_rows = [page_rows]

                if total is None:
                    total = parse_content_range(response.headers.get("Content-Range"))

                all_rows.extend(page_rows)
                offset += len(page_rows)

                # Stop when we've collected all rows or got an empty page
                if not page_rows or (total is not None and offset >= total):
                    break

        except HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            note = summarize_error(body) or exc.reason
            return DumpResult(
                table=table, rows=[], row_count=0,
                error=f"HTTP {exc.code}: {note}",
            )
        except socket.timeout:
            return DumpResult(
                table=table, rows=[], row_count=0,
                error=f"timeout after {timeout_seconds}s reading {table}",
            )
        except URLError as exc:
            return DumpResult(
                table=table, rows=[], row_count=0,
                error=f"{exc.reason} reading {table}",
            )
        except json.JSONDecodeError:
            return DumpResult(
                table=table, rows=[], row_count=0,
                error=f"non-JSON response while reading {table}",
            )

    return DumpResult(table=table, rows=all_rows, row_count=len(all_rows), error=None)



def normalize_project_ref(project_ref: str) -> str:
    cleaned = project_ref.strip().lower()
    if cleaned.endswith(".supabase.co"):
        cleaned = cleaned[: -len(".supabase.co")]
    if not PROJECT_REF_RE.fullmatch(cleaned):
        raise FetchError(
            "Invalid Supabase project ref. Pass just the subdomain, for example: vumzqsgkdkdaniowsafm"
        )
    return f"https://{cleaned}.supabase.co"


def normalize_project_target(project_ref: str | None = None, project_url: str | None = None) -> str:
    if bool(project_ref) == bool(project_url):
        raise FetchError("Provide exactly one of project_ref or project_url.")
    if project_ref:
        return normalize_project_ref(project_ref)
    assert project_url is not None
    if "://" not in project_url:
        project_url = f"https://{project_url}"
    parsed = urlparse(project_url)
    scheme = parsed.scheme or "https"
    netloc = parsed.netloc or parsed.path
    return f"{scheme}://{netloc}".rstrip("/")


def extract_api_key(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
    api_key: str | None = None,
) -> tuple[str, str | None]:
    target = project_url or project_ref or ""
    parsed = urlparse(target if "://" in target else f"https://{target}")
    query_api_key = parse_qs(parsed.query).get("apikey", [None])[0]
    cleaned_url = normalize_project_target(project_ref=project_ref, project_url=project_url)
    return cleaned_url, api_key or query_api_key


def fetch_live_schema(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
    api_key: str,
    timeout_seconds: int = 20,
) -> SchemaSnapshot:
    base_url, resolved_api_key = extract_api_key(project_ref=project_ref, project_url=project_url, api_key=api_key)
    if not resolved_api_key:
        raise FetchError("An API key is required to fetch the live schema.")
    request = Request(
        url=f"{base_url}/rest/v1/",
        headers={
            "Accept": "application/openapi+json",
            "apikey": resolved_api_key,
            "Authorization": f"Bearer {resolved_api_key}",
        },
        method="GET",
    )
    try:
        with timed_urlopen(request, timeout_seconds) as response:
            payload: dict[str, Any] = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise FetchError(f"HTTP {exc.code} while fetching live schema: {body}") from exc
    except URLError as exc:
        raise FetchError(f"Could not reach Supabase project: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise FetchError("Supabase returned a non-JSON response.") from exc

    return parse_schema(payload, source=f"{base_url}/rest/v1/")


def probe_table(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
    api_key: str | None,
    table: str,
    timeout_seconds: int = 20,
    limit: int = 1,
) -> ProbeResult:
    base_url, resolved_api_key = extract_api_key(project_ref=project_ref, project_url=project_url, api_key=api_key)
    if not resolved_api_key:
        raise FetchError("An API key is required to probe live endpoints.")

    url = f"{base_url}/rest/v1/{quote(table)}?select=*&limit={limit}"
    request = Request(
        url=url,
        headers={
            "Accept": "application/json",
            "apikey": resolved_api_key,
            "Authorization": f"Bearer {resolved_api_key}",
            "Prefer": "count=exact",
            "Range-Unit": "items",
            "Range": f"0-{max(limit - 1, 0)}",
        },
        method="GET",
    )

    try:
        with timed_urlopen(request, timeout_seconds) as response:
            status_code = getattr(response, "status", 200)
            body = response.read().decode("utf-8")
            payload = json.loads(body) if body else []
            row_count = parse_content_range(response.headers.get("Content-Range"))
            rows_returned = len(payload) if isinstance(payload, list) else 1
            data_accessible = rows_returned > 0
            note = "rows returned" if data_accessible else "empty recordset"
            return ProbeResult(
                table=table,
                url=url,
                reachable=True,
                data_accessible=data_accessible,
                status_code=status_code,
                row_count=row_count,
                rows_returned=rows_returned,
                note=note,
            )
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        note = summarize_error(body) or exc.reason
        return ProbeResult(
            table=table,
            url=url,
            reachable=False,
            data_accessible=False,
            status_code=exc.code,
            row_count=None,
            rows_returned=None,
            note=note,
        )
    except socket.timeout:
        return ProbeResult(
            table=table,
            url=url,
            reachable=False,
            data_accessible=False,
            status_code=0,
            row_count=None,
            rows_returned=None,
            note=f"timeout after {timeout_seconds}s probing {table}",
        )
    except URLError as exc:
        return ProbeResult(
            table=table,
            url=url,
            reachable=False,
            data_accessible=False,
            status_code=0,
            row_count=None,
            rows_returned=None,
            note=f"{exc.reason} probing {table}",
        )
    except json.JSONDecodeError as exc:
        raise FetchError(f"Supabase returned a non-JSON response while probing {table}.") from exc


def probe_table_write(
    *,
    project_ref: str | None = None,
    project_url: str | None = None,
    api_key: str | None,
    table: TableDef,
    timeout_seconds: int = 20,
    test_post: bool = False,
) -> WriteProbeResult:
    base_url, resolved_api_key = extract_api_key(project_ref=project_ref, project_url=project_url, api_key=api_key)
    if not resolved_api_key:
        raise FetchError("An API key is required to probe live endpoints.")

    patch_result = probe_patch_write(
        base_url=base_url,
        api_key=resolved_api_key,
        table=table,
        timeout_seconds=timeout_seconds,
    )
    delete_result = probe_delete_write(
        base_url=base_url,
        api_key=resolved_api_key,
        table=table,
        timeout_seconds=timeout_seconds,
    )
    post_result = probe_post_write(
        base_url=base_url,
        api_key=resolved_api_key,
        table=table,
        timeout_seconds=timeout_seconds,
        test_post=test_post,
    )
    return WriteProbeResult(table=table.name, patch=patch_result, delete=delete_result, post=post_result)


def probe_patch_write(*, base_url: str, api_key: str, table: TableDef, timeout_seconds: int) -> WriteMethodResult:
    if "patch" not in table.methods:
        return WriteMethodResult("patch", False, False, None, None, None, "not advertised in schema")

    filter_field, filter_value = choose_impossible_filter(table)
    if not filter_field:
        return WriteMethodResult("patch", True, False, None, None, None, "no safe filter available for a no-op update probe")

    payload = choose_patch_payload(table)
    if not payload:
        return WriteMethodResult("patch", True, False, None, None, None, "no safe update payload could be generated")

    url = f"{base_url}/rest/v1/{quote(table.name)}?{quote(filter_field)}=eq.{quote(filter_value)}"
    request = Request(
        url=url,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "Prefer": "count=exact,return=minimal",
        },
        data=json.dumps(payload).encode("utf-8"),
        method="PATCH",
    )
    return send_write_probe(request, "patch", safe_note="accepted no-op update probe", timeout_seconds=timeout_seconds)


def probe_delete_write(*, base_url: str, api_key: str, table: TableDef, timeout_seconds: int) -> WriteMethodResult:
    if "delete" not in table.methods:
        return WriteMethodResult("delete", False, False, None, None, None, "not advertised in schema")

    filter_field, filter_value = choose_impossible_filter(table)
    if not filter_field:
        return WriteMethodResult("delete", True, False, None, None, None, "no safe filter available for a no-op delete probe")

    url = f"{base_url}/rest/v1/{quote(table.name)}?{quote(filter_field)}=eq.{quote(filter_value)}"
    request = Request(
        url=url,
        headers={
            "Accept": "application/json",
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "Prefer": "count=exact,return=minimal",
        },
        method="DELETE",
    )
    return send_write_probe(request, "delete", safe_note="accepted no-op delete probe", timeout_seconds=timeout_seconds)


def probe_post_write(
    *,
    base_url: str,
    api_key: str,
    table: TableDef,
    timeout_seconds: int,
    test_post: bool,
) -> WriteMethodResult:
    if "post" not in table.methods:
        return WriteMethodResult("post", False, False, None, None, None, "not advertised in schema")
    if not test_post:
        return WriteMethodResult(
            "post",
            True,
            False,
            None,
            None,
            None,
            "not safely tested; pass --test-post to attempt a real insert with cleanup",
        )

    payload = choose_insert_payload(table)
    if not payload:
        return WriteMethodResult(
            "post",
            True,
            True,
            None,
            None,
            None,
            "insert probe inconclusive; could not build a payload for required fields",
        )

    url = f"{base_url}/rest/v1/{quote(table.name)}"
    request = Request(
        url=url,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "Prefer": "return=representation",
        },
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
    )

    try:
        with timed_urlopen(request, timeout_seconds) as response:
            status_code = getattr(response, "status", 200)
            body = response.read().decode("utf-8")
            payload_rows = json.loads(body) if body else []
            inserted_row = payload_rows[0] if isinstance(payload_rows, list) and payload_rows else None
            cleanup_note = cleanup_inserted_row(
                base_url=base_url,
                api_key=api_key,
                table=table,
                inserted_row=inserted_row,
                timeout_seconds=timeout_seconds,
            )
            return WriteMethodResult(
                "post",
                True,
                True,
                True,
                True,
                status_code,
                cleanup_note,
            )
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        note = summarize_error(body) or exc.reason
        denied = exc.code in {401, 403}
        return WriteMethodResult(
            "post",
            True,
            True,
            False if denied else None,
            False if denied else None,
            exc.code,
            ("insert denied: " if denied else "insert probe inconclusive: ") + note,
        )
    except socket.timeout:
        return WriteMethodResult(
            "post",
            True,
            True,
            False,
            False,
            None,
            f"timeout after {timeout_seconds}s probing post",
        )
    except URLError as exc:
        return WriteMethodResult(
            "post",
            True,
            True,
            False,
            False,
            None,
            f"{exc.reason} probing post",
        )


def cleanup_inserted_row(
    *,
    base_url: str,
    api_key: str,
    table: TableDef,
    inserted_row: dict[str, Any] | None,
    timeout_seconds: int,
) -> str:
    if not inserted_row:
        return "insert succeeded, but cleanup could not be confirmed because the inserted row was not returned"

    cleanup_field = None
    cleanup_value = None
    for candidate in ("id",):
        if candidate in inserted_row and candidate in table.row_filters:
            cleanup_field = candidate
            cleanup_value = inserted_row[candidate]
            break
    if cleanup_field is None:
        return "insert succeeded, but cleanup could not run because no filterable primary key was returned"

    request = Request(
        url=f"{base_url}/rest/v1/{quote(table.name)}?{quote(cleanup_field)}=eq.{quote(str(cleanup_value))}",
        headers={
            "Accept": "application/json",
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "Prefer": "count=exact,return=minimal",
        },
        method="DELETE",
    )
    try:
        with timed_urlopen(request, timeout_seconds) as response:
            row_count = parse_content_range(response.headers.get("Content-Range"))
            if row_count == 0:
                return "insert succeeded and cleanup succeeded"
            if row_count is None:
                return "insert succeeded; cleanup request was accepted but affected row count was not returned"
            return f"insert succeeded; cleanup reported {row_count} affected rows"
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        note = summarize_error(body) or exc.reason
        return f"insert succeeded, but cleanup failed: {note}"


def send_write_probe(request: Request, method: str, safe_note: str, timeout_seconds: int = 30) -> WriteMethodResult:
    try:
        with timed_urlopen(request, timeout_seconds) as response:
            status_code = getattr(response, "status", 200)
            body = response.read().decode("utf-8")
            row_count = parse_content_range(response.headers.get("Content-Range"))
            if row_count == 0:
                note = safe_note
            elif row_count is None:
                note = f"{safe_note}; affected row count not returned"
            else:
                note = f"warning: server reported {row_count} affected rows"
            return WriteMethodResult(
                method=method,
                supported=True,
                safely_tested=True,
                request_accepted=True,
                actual_write_confirmed=False,
                status_code=status_code,
                note=note,
            )
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        note = summarize_error(body) or exc.reason
        return WriteMethodResult(
            method=method,
            supported=True,
            safely_tested=True,
            request_accepted=False,
            actual_write_confirmed=False,
            status_code=exc.code,
            note=note,
        )
    except socket.timeout:
        return WriteMethodResult(
            method=method,
            supported=True,
            safely_tested=True,
            request_accepted=False,
            actual_write_confirmed=False,
            status_code=None,
            note=f"timeout after {timeout_seconds}s probing {method}",
        )
    except URLError as exc:
        return WriteMethodResult(
            method=method,
            supported=True,
            safely_tested=True,
            request_accepted=False,
            actual_write_confirmed=False,
            status_code=None,
            note=f"{exc.reason} probing {method}",
        )


def choose_impossible_filter(table: TableDef) -> tuple[str | None, str | None]:
    candidates = [
        "id",
        "project_id",
        "user_id",
        "mission_id",
        "shift_id",
        "soldier_id",
        "owner_id",
        "invited_by",
    ]
    for field in candidates:
        if field in table.row_filters:
            sample = sample_filter_value(table.properties.get(field, {}), impossible=True)
            if sample is not None:
                return field, sample
    for field in sorted(table.row_filters):
        sample = sample_filter_value(table.properties.get(field, {}), impossible=True)
        if sample is not None:
            return field, sample
    return None, None


def choose_patch_payload(table: TableDef) -> dict[str, Any]:
    excluded = {"id", "created_at", "updated_at"}
    preferred = [
        "name",
        "note",
        "role",
        "status",
        "color_index",
        "sort_order",
        "column_num",
        "is_available",
        "is_published",
        "time_slot_increment_minutes",
        "time_slot_mode",
    ]
    for field in preferred:
        if field in table.properties and field not in excluded:
            sample = sample_field_value(table.properties[field])
            if sample is not None:
                return {field: sample}
    for field in sorted(table.properties):
        if field in excluded or field.endswith("_at"):
            continue
        sample = sample_field_value(table.properties[field])
        if sample is not None:
            return {field: sample}
    return {}


def choose_insert_payload(table: TableDef) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for field in sorted(table.required_fields):
        property_spec = table.properties.get(field, {})
        if property_spec.get("default") is not None:
            continue
        if field in {"id", "created_at", "updated_at"}:
            continue
        sample = sample_insert_value(field, property_spec)
        if sample is None:
            return {}
        payload[field] = sample

    if payload:
        return payload

    optional_payload = choose_patch_payload(table)
    return optional_payload


def sample_filter_value(property_spec: dict[str, Any], *, impossible: bool) -> str | None:
    fmt = property_spec.get("format")
    typ = property_spec.get("type")
    if fmt == "uuid" or property_spec.get("description", "").find("<pk/>") != -1:
        return "00000000-0000-0000-0000-000000000000"
    if typ == "integer":
        return "-2147483648"
    if typ == "number":
        return "-99999999"
    if typ == "boolean":
        return "false"
    if "timestamp" in str(fmt):
        return "0001-01-01T00:00:00Z"
    if typ == "string" or fmt == "text":
        return "__codex_write_probe__"
    return "__codex_write_probe__" if impossible else None


def sample_field_value(property_spec: dict[str, Any]) -> Any | None:
    fmt = property_spec.get("format")
    typ = property_spec.get("type")
    if typ == "boolean":
        return False
    if typ == "integer":
        return 0
    if typ == "number":
        return 0
    if fmt == "uuid":
        return "00000000-0000-0000-0000-000000000000"
    if "timestamp" in str(fmt):
        return "2000-01-01T00:00:00Z"
    if typ == "array":
        return []
    if typ == "object":
        return {}
    if typ == "string" or fmt == "text":
        return "codex-write-probe"
    return None


def sample_insert_value(field_name: str, property_spec: dict[str, Any]) -> Any | None:
    if field_name.endswith("_id"):
        return "00000000-0000-0000-0000-000000000000"
    return sample_field_value(property_spec)


def parse_content_range(header_value: str | None) -> int | None:
    if not header_value or "/" not in header_value:
        return None
    _, total = header_value.split("/", 1)
    if total == "*":
        return None
    try:
        return int(total)
    except ValueError:
        return None


def summarize_error(body: str) -> str:
    if not body:
        return "request failed"
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return body.strip()[:160]

    if isinstance(payload, dict):
        message = payload.get("message") or payload.get("hint") or payload.get("error")
        if message:
            return str(message)
    return json.dumps(payload, separators=(",", ":"))[:160]
