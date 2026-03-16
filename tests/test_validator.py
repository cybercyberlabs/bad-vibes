from __future__ import annotations

import argparse
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from bad_vibes.compare import analyze_schema, compare_schemas
from bad_vibes.cli import (
    build_parser,
    build_access_rows,
    build_exposure_rows,
    build_write_row,
    cmd_dump,
    format_write_method_result,
    run_discovered_probes,
)
from bad_vibes.discovery import (
    DiscoveryFinding,
    DiscoveryReport,
    ScriptAsset,
    discover_supabase,
    scan_assets_for_supabase,
)
from bad_vibes.schema import SchemaSnapshot, parse_schema
from bad_vibes.supabase import (
    DumpResult,
    ProbeResult,
    WriteMethodResult,
    WriteProbeResult,
    derive_project_name,
    extract_api_key,
    fetch_live_schema,
    normalize_project_ref,
    probe_table,
    read_all_rows,
)


def build_schema(*, host: str = "example.supabase.co:443", include_extra_rpc: bool = False) -> dict:
    paths = {
        "/": {"get": {"responses": {"200": {"description": "OK"}}}},
        "/project_invitations": {
            "get": {
                "parameters": [
                    {"$ref": "#/parameters/rowFilter.project_invitations.email"},
                    {"$ref": "#/parameters/rowFilter.project_invitations.token"},
                ]
            },
            "post": {"parameters": []},
            "patch": {
                "parameters": [
                    {"$ref": "#/parameters/rowFilter.project_invitations.token"},
                ]
            },
            "delete": {"parameters": []},
        },
        "/rpc/accept_invitation": {
            "post": {
                "parameters": [
                    {
                        "in": "body",
                        "name": "args",
                        "required": True,
                        "schema": {
                            "type": "object",
                            "properties": {"invitation_id": {"type": "string"}},
                        },
                    }
                ]
            }
        },
    }
    if include_extra_rpc:
        paths["/rpc/current_user_email"] = {
            "get": {"parameters": []},
        }

    return {
        "swagger": "2.0",
        "host": host,
        "paths": paths,
        "definitions": {
            "project_invitations": {
                "required": ["id", "token", "email"],
                "properties": {
                    "id": {"type": "string"},
                    "token": {"type": "string"},
                    "email": {"type": "string"},
                },
            }
        },
        "parameters": {
            "rowFilter.project_invitations.email": {
                "name": "email",
                "in": "query",
                "type": "string",
            },
            "rowFilter.project_invitations.token": {
                "name": "token",
                "in": "query",
                "type": "string",
            },
        },
    }


class SchemaValidatorTests(unittest.TestCase):
    def test_analyze_flags_expected_findings(self) -> None:
        schema = parse_schema(build_schema(), source="fixture.json")

        findings = analyze_schema(schema)
        codes = {finding.code for finding in findings}

        self.assertIn("live_host_exposed", codes)
        self.assertIn("auth_not_documented", codes)
        self.assertIn("broad_write_surface", codes)
        self.assertIn("sensitive_fields_readable_in_schema", codes)
        self.assertIn("risky_row_filters", codes)

    def test_compare_detects_host_and_rpc_drift(self) -> None:
        local = parse_schema(build_schema(), source="local.json")
        live = parse_schema(
            build_schema(host="other.supabase.co:443", include_extra_rpc=True),
            source="live.json",
        )

        findings = compare_schemas(local, live)
        codes = {finding.code for finding in findings}

        self.assertIn("host_mismatch", codes)
        self.assertIn("rpc_missing_in_local", codes)

    @patch("bad_vibes.supabase.urlopen")
    def test_probe_table_marks_empty_recordset_without_false_positive(self, mock_urlopen) -> None:
        class FakeResponse:
            status = 200

            def __init__(self) -> None:
                self.headers = {"Content-Range": "*/0"}

            def read(self) -> bytes:
                return json.dumps([]).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        mock_urlopen.return_value = FakeResponse()

        result = probe_table(
            project_url="https://example.supabase.co/rest/v1/project_members?apikey=test",
            api_key=None,
            table="project_members",
        )

        self.assertTrue(result.reachable)
        self.assertFalse(result.data_accessible)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.row_count, 0)
        self.assertEqual(result.note, "empty recordset")

    def test_build_exposure_rows_combines_schema_and_live_probe(self) -> None:
        schema = parse_schema(build_schema(), source="fixture.json")
        probe_results = [
            ProbeResult(
                table="project_invitations",
                url="https://example.supabase.co/rest/v1/project_invitations",
                reachable=True,
                data_accessible=False,
                status_code=200,
                row_count=0,
                rows_returned=0,
                note="empty recordset",
            )
        ]

        rows = build_exposure_rows(schema, probe_results)

        self.assertEqual(rows[0]["table"], "project_invitations")
        self.assertEqual(rows[0]["live_status"], "reachable but empty")
        self.assertEqual(rows[0]["data_accessible"], False)
        self.assertIn("token", rows[0]["sensitive_fields"])
        self.assertIn("token", rows[0]["risky_filters"])

    def test_project_ref_normalizes_to_base_supabase_url(self) -> None:
        self.assertEqual(
            normalize_project_ref("fakeprojectref00test"),
            "https://fakeprojectref00test.supabase.co",
        )

    def test_full_rest_url_is_reduced_to_base_project_host(self) -> None:
        base_url, api_key = extract_api_key(
            project_url="https://fakeprojectref00test.supabase.co/rest/v1/project_members?apikey=test-key"
        )
        self.assertEqual(base_url, "https://fakeprojectref00test.supabase.co")
        self.assertEqual(api_key, "test-key")

    def test_write_row_format_is_explicit_about_safe_limits(self) -> None:
        result = WriteProbeResult(
            table="project_members",
            patch=WriteMethodResult("patch", True, True, True, False, 204, "accepted no-op update probe"),
            delete=WriteMethodResult("delete", True, True, False, False, 401, "permission denied"),
            post=WriteMethodResult("post", True, False, None, None, None, "not safely tested; insert probes could modify data"),
        )

        row = build_write_row(result)

        self.assertEqual(format_write_method_result(result.patch), "accepted no-op")
        self.assertEqual(format_write_method_result(result.delete), "denied")
        self.assertEqual(format_write_method_result(result.post), "not safely tested")
        self.assertIn("POST: not safely tested", row["notes"])

    def test_build_access_rows_uses_simple_yes_no_unknown_values(self) -> None:
        schema = parse_schema(build_schema(), source="fixture.json")
        read_results = [
            ProbeResult(
                table="project_invitations",
                url="https://example.supabase.co/rest/v1/project_invitations",
                reachable=True,
                data_accessible=False,
                status_code=200,
                row_count=0,
                rows_returned=0,
                note="empty recordset",
            )
        ]
        write_results = [
            WriteProbeResult(
                table="project_invitations",
                patch=WriteMethodResult("patch", True, True, True, False, 204, "accepted no-op update probe"),
                delete=WriteMethodResult("delete", True, True, False, False, 401, "permission denied"),
                post=WriteMethodResult("post", True, False, None, None, None, "not safely tested"),
            )
        ]

        rows = build_access_rows(schema, read_results, write_results)

        self.assertEqual(rows[0]["schema"], "yes")
        self.assertEqual(rows[0]["readable"], "no")
        self.assertEqual(rows[0]["writable"], "unknown")
        self.assertEqual(rows[0]["updateable"], "yes")
        self.assertEqual(rows[0]["deletable"], "no")

    def test_build_access_rows_marks_confirmed_post_as_yes(self) -> None:
        schema = parse_schema(build_schema(), source="fixture.json")
        write_results = [
            WriteProbeResult(
                table="project_invitations",
                patch=WriteMethodResult("patch", True, True, True, False, 204, "accepted no-op update probe"),
                delete=WriteMethodResult("delete", True, True, True, False, 204, "accepted no-op delete probe"),
                post=WriteMethodResult("post", True, True, True, True, 201, "insert succeeded and cleanup succeeded"),
            )
        ]

        rows = build_access_rows(schema, None, write_results)

        self.assertEqual(rows[0]["writable"], "yes")

    def test_probe_access_parser_allows_omitting_schema_file(self) -> None:
        parser = build_parser()
        args = parser.parse_args(
            [
                "probe-access",
                "--project-ref",
                "fakeprojectref00test",
                "--api-key",
                "test-key",
            ]
        )

        self.assertIsNone(args.schema_file)
        self.assertEqual(args.project_ref, "fakeprojectref00test")

    @patch("bad_vibes.supabase.urlopen")
    def test_fetch_live_schema_uses_rest_v1_openapi_path(self, mock_urlopen) -> None:
        class FakeResponse:
            def read(self) -> bytes:
                return json.dumps({"swagger": "2.0", "paths": {}, "definitions": {}, "parameters": {}}).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        mock_urlopen.return_value = FakeResponse()

        fetch_live_schema(project_ref="fakeprojectref00test", api_key="test-key")

        request = mock_urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://fakeprojectref00test.supabase.co/rest/v1/")

    def test_scan_assets_detects_create_client(self) -> None:
        assets = [
            ScriptAsset(
                kind="inline",
                source="https://example.com#inline-script-1",
                content=(
                    'const client = createClient("https://fakeprojectref00test.supabase.co",'
                    ' "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaa.bbbb");'
                ),
            )
        ]

        findings = scan_assets_for_supabase(assets)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].project_ref, "fakeprojectref00test")
        self.assertEqual(findings[0].indicator, "createClient")

    @patch("bad_vibes.discovery.urlopen")
    def test_discover_supabase_fetches_inline_and_external_scripts(self, mock_urlopen) -> None:
        responses = {
            "https://example.com": """
                <html>
                  <head>
                    <script>const url = "https://fakeprojectref00test.supabase.co";</script>
                    <script src="/assets/app.js"></script>
                  </head>
                </html>
            """,
            "https://example.com/assets/app.js": (
                'createClient("https://fakeprojectref00test.supabase.co",'
                ' "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaa.bbbb");'
            ),
        }

        class FakeResponse:
            def __init__(self, body: str) -> None:
                self.body = body

            def read(self, amt: int | None = None) -> bytes:
                payload = self.body.encode("utf-8")
                return payload if amt is None else payload[:amt]

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        def fake_urlopen(request, timeout=20):
            return FakeResponse(responses[request.full_url])

        mock_urlopen.side_effect = fake_urlopen

        report = discover_supabase(url="https://example.com", max_scripts=5)

        self.assertEqual(report.assets_scanned, 2)
        self.assertTrue(any(finding.api_key for finding in report.findings))
        self.assertTrue(any(finding.source.endswith("/assets/app.js") for finding in report.findings))

    def test_discover_parser_accepts_url(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["discover", "https://example.com"])

        self.assertEqual(args.command, "discover")
        self.assertEqual(args.url, "https://example.com")

    def test_discover_parser_accepts_run_probe_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["discover", "https://example.com", "--run-probe", "--test-post"])

        self.assertTrue(args.run_probe)
        self.assertTrue(args.test_post)

    @patch("bad_vibes.cli.probe_table_write")
    @patch("bad_vibes.cli.probe_table")
    @patch("bad_vibes.cli.fetch_live_schema")
    def test_run_discovered_probes_dedupes_duplicate_findings(self, mock_fetch_live_schema, mock_probe_table, mock_probe_table_write) -> None:
        schema = parse_schema(build_schema(), source="fixture.json")
        mock_fetch_live_schema.return_value = schema
        mock_probe_table.return_value = ProbeResult(
            table="project_invitations",
            url="https://example.supabase.co/rest/v1/project_invitations",
            reachable=True,
            data_accessible=False,
            status_code=200,
            row_count=0,
            rows_returned=0,
            note="empty recordset",
        )
        mock_probe_table_write.return_value = WriteProbeResult(
            table="project_invitations",
            patch=WriteMethodResult("patch", True, True, True, False, 204, "accepted no-op update probe"),
            delete=WriteMethodResult("delete", True, True, True, False, 204, "accepted no-op delete probe"),
            post=WriteMethodResult("post", True, False, None, None, None, "not safely tested"),
        )
        report = DiscoveryReport(
            url="https://example.com",
            assets_scanned=2,
            findings=[
                DiscoveryFinding(
                    project_ref="fakeprojectref00test",
                    project_url="https://fakeprojectref00test.supabase.co",
                    api_key="key-1",
                    source="https://example.com#inline-script-1",
                    source_kind="inline",
                    indicator="createClient",
                    confidence="high",
                    snippet="...",
                ),
                DiscoveryFinding(
                    project_ref="fakeprojectref00test",
                    project_url="https://fakeprojectref00test.supabase.co",
                    api_key="key-1",
                    source="https://example.com/assets/app.js",
                    source_kind="external",
                    indicator="supabase_url+jwt",
                    confidence="medium",
                    snippet="...",
                ),
            ],
        )

        runs = run_discovered_probes(report, test_post=False, timeout_seconds=30, silent=True)

        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["project_ref"], "fakeprojectref00test")

    # ── Preservation Property Tests (Task 2) ──────────────────────────────
    # **Validates: Requirements 3.1, 3.2, 3.3, 3.4**
    # These tests capture existing correct behavior on UNFIXED code so that
    # the upcoming fix can be verified not to regress anything.

    @patch("bad_vibes.discovery.urlopen")
    def test_preservation_all_scripts_under_limit_produce_correct_findings(self, mock_urlopen) -> None:
        """When all external scripts are fetched successfully and within max_bytes,
        discover_supabase produces the expected findings and assets_scanned count.

        Validates: Requirements 3.1
        """
        html_page = """
            <html>
              <head>
                <script>var x = 1;</script>
                <script src="/assets/app.js"></script>
                <script src="/assets/vendor.js"></script>
              </head>
            </html>
        """
        external_app = (
            'createClient("https://faketestrefabcdefgh.supabase.co",'
            ' "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaa.bbbb");'
        )
        external_vendor = 'console.log("no supabase here");'

        responses = {
            "https://example.com": html_page,
            "https://example.com/assets/app.js": external_app,
            "https://example.com/assets/vendor.js": external_vendor,
        }

        class FakeResponse:
            def __init__(self, body: str) -> None:
                self.body = body

            def read(self, amt: int | None = None) -> bytes:
                payload = self.body.encode("utf-8")
                return payload if amt is None else payload[:amt]

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        def fake_urlopen(request, timeout=20):
            return FakeResponse(responses[request.full_url])

        mock_urlopen.side_effect = fake_urlopen

        report = discover_supabase(url="https://example.com", max_scripts=10)

        # 1 inline + 2 external = 3 assets scanned
        self.assertEqual(report.assets_scanned, 3)
        # The external app.js has a createClient call → at least 1 finding
        self.assertGreaterEqual(len(report.findings), 1)
        self.assertTrue(
            any(f.source.endswith("/assets/app.js") for f in report.findings),
            "Finding from external app.js should be present",
        )
        self.assertTrue(
            any(f.indicator == "createClient" and f.confidence == "high" for f in report.findings),
            "High-confidence createClient finding expected",
        )
        self.assertEqual(report.url, "https://example.com")

    @patch("bad_vibes.discovery.urlopen")
    def test_preservation_inline_credentials_detected_regardless_of_externals(self, mock_urlopen) -> None:
        """Inline scripts with Supabase credentials are detected regardless of
        external script outcomes.

        Validates: Requirements 3.2
        """
        html_page = """
            <html>
              <head>
                <script>
                  const client = createClient("https://fakeinlineproj.supabase.co",
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.inline.test");
                </script>
                <script src="/assets/clean.js"></script>
              </head>
            </html>
        """
        external_clean = 'console.log("nothing interesting");'

        responses = {
            "https://example.com": html_page,
            "https://example.com/assets/clean.js": external_clean,
        }

        class FakeResponse:
            def __init__(self, body: str) -> None:
                self.body = body

            def read(self, amt: int | None = None) -> bytes:
                payload = self.body.encode("utf-8")
                return payload if amt is None else payload[:amt]

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        def fake_urlopen(request, timeout=20):
            return FakeResponse(responses[request.full_url])

        mock_urlopen.side_effect = fake_urlopen

        report = discover_supabase(url="https://example.com", max_scripts=10)

        # 1 inline + 1 external = 2 assets
        self.assertEqual(report.assets_scanned, 2)
        # Inline credential must be detected
        inline_findings = [f for f in report.findings if f.source_kind == "inline"]
        self.assertGreaterEqual(len(inline_findings), 1, "Inline Supabase credentials must be detected")
        self.assertTrue(
            any(f.project_ref == "fakeinlineproj" for f in inline_findings),
            "Inline finding should have project_ref 'fakeinlineproj'",
        )

    @patch("bad_vibes.discovery.urlopen")
    def test_preservation_no_credentials_yields_empty_findings(self, mock_urlopen) -> None:
        """When no scripts contain Supabase credentials and no scripts are skipped,
        the report has empty findings.

        Validates: Requirements 3.4
        """
        html_page = """
            <html>
              <head>
                <script>var x = 42;</script>
                <script src="/assets/utils.js"></script>
              </head>
            </html>
        """
        external_utils = 'function add(a, b) { return a + b; }'

        responses = {
            "https://example.com": html_page,
            "https://example.com/assets/utils.js": external_utils,
        }

        class FakeResponse:
            def __init__(self, body: str) -> None:
                self.body = body

            def read(self, amt: int | None = None) -> bytes:
                payload = self.body.encode("utf-8")
                return payload if amt is None else payload[:amt]

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        def fake_urlopen(request, timeout=20):
            return FakeResponse(responses[request.full_url])

        mock_urlopen.side_effect = fake_urlopen

        report = discover_supabase(url="https://example.com", max_scripts=10)

        # 1 inline + 1 external = 2 assets
        self.assertEqual(report.assets_scanned, 2)
        self.assertEqual(len(report.findings), 0, "No Supabase content → empty findings")

    def test_preservation_discovery_report_to_dict_structure(self) -> None:
        """DiscoveryReport.to_dict() must include url, assets_scanned, and findings keys.

        Validates: Requirements 3.3
        """
        report = DiscoveryReport(
            url="https://example.com",
            assets_scanned=5,
            findings=[
                DiscoveryFinding(
                    project_ref="testref",
                    project_url="https://testref.supabase.co",
                    api_key="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test.key",
                    source="https://example.com#inline-script-1",
                    source_kind="inline",
                    indicator="createClient",
                    confidence="high",
                    snippet="createClient(...)",
                ),
            ],
        )

        result = report.to_dict()

        self.assertIn("url", result)
        self.assertIn("assets_scanned", result)
        self.assertIn("findings", result)
        self.assertEqual(result["url"], "https://example.com")
        self.assertEqual(result["assets_scanned"], 5)
        self.assertIsInstance(result["findings"], list)
        self.assertEqual(len(result["findings"]), 1)

    def test_preservation_discovery_report_json_serializable(self) -> None:
        """DiscoveryReport.to_dict() output must be JSON-serializable and contain
        the correct structure.

        Validates: Requirements 3.3
        """
        report = DiscoveryReport(
            url="https://example.com",
            assets_scanned=0,
            findings=[],
        )

        result = report.to_dict()
        json_str = json.dumps(result, indent=2, sort_keys=True)
        parsed = json.loads(json_str)

        self.assertEqual(parsed["url"], "https://example.com")
        self.assertEqual(parsed["assets_scanned"], 0)
        self.assertEqual(parsed["findings"], [])

    @patch("bad_vibes.discovery.urlopen")
    def test_skipped_scripts_recorded_for_oversized_and_failed_fetches(self, mock_urlopen) -> None:
        """Bug condition exploration: oversized and HTTP-error scripts must appear in
        report.skipped_scripts.  On UNFIXED code this test is EXPECTED TO FAIL
        (e.g. AttributeError: 'DiscoveryReport' has no attribute 'skipped_scripts').

        Validates: Requirements 1.1, 1.2, 1.3, 2.1, 2.3
        """
        html_page = """
            <html>
              <head>
                <script src="/assets/big-bundle.js"></script>
                <script src="/assets/protected.js"></script>
              </head>
            </html>
        """

        oversized_body = "x" * (2 * 1024 * 1024)  # 2 MB — exceeds 1.5 MB default

        class FakeResponse:
            def __init__(self, body: str) -> None:
                self.body = body

            def read(self, amt: int | None = None) -> bytes:
                payload = self.body.encode("utf-8")
                return payload if amt is None else payload[:amt]

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

        def fake_urlopen(request, timeout=20):
            url = request.full_url
            if url == "https://example.com":
                return FakeResponse(html_page)
            if url == "https://example.com/assets/big-bundle.js":
                return FakeResponse(oversized_body)
            if url == "https://example.com/assets/protected.js":
                raise HTTPError(
                    url=url,
                    code=403,
                    msg="Forbidden",
                    hdrs={},  # type: ignore[arg-type]
                    fp=__import__("io").BytesIO(b"access denied"),
                )
            raise AssertionError(f"Unexpected URL: {url}")

        mock_urlopen.side_effect = fake_urlopen

        report = discover_supabase(url="https://example.com", max_scripts=5, max_bytes=1_500_000)

        # --- assertions that encode the EXPECTED (fixed) behavior ---
        self.assertTrue(
            hasattr(report, "skipped_scripts"),
            "DiscoveryReport must have a 'skipped_scripts' attribute",
        )
        self.assertGreaterEqual(len(report.skipped_scripts), 2)

        skipped_urls = [s.url for s in report.skipped_scripts]
        self.assertIn("https://example.com/assets/big-bundle.js", skipped_urls)
        self.assertIn("https://example.com/assets/protected.js", skipped_urls)

        for entry in report.skipped_scripts:
            self.assertTrue(entry.url, "skipped script entry must have a non-empty url")
            self.assertTrue(entry.reason, "skipped script entry must have a non-empty reason")


    # ── Task 6.1: Unit tests for parser and defaults ────────────────────

    def test_dump_parser_accepts_project_ref_and_api_key(self) -> None:
        """Parser accepts dump --project-ref REF --api-key KEY.
        Validates: Requirements 1.1, 1.2
        """
        parser = build_parser()
        args = parser.parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        self.assertEqual(args.command, "dump")
        self.assertEqual(args.project_ref, "testref")
        self.assertEqual(args.api_key, "testkey")

    def test_dump_parser_defaults_output_dir(self) -> None:
        """--output-dir defaults to '.' when omitted.
        Validates: Requirements 1.3, 1.4
        """
        parser = build_parser()
        args = parser.parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        self.assertEqual(args.output_dir, "bv_dumps")

    def test_dump_parser_defaults_timeout(self) -> None:
        """--timeout defaults to 30 when omitted.
        Validates: Requirements 1.6
        """
        parser = build_parser()
        args = parser.parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        self.assertEqual(args.timeout, 30)

    def test_dump_parser_defaults_format(self) -> None:
        """--format defaults to 'text' when omitted.
        Validates: Requirements 1.5
        """
        parser = build_parser()
        args = parser.parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        self.assertEqual(args.format, "text")

    def test_dump_parser_accepts_table_flag(self) -> None:
        """Parser accepts --table to restrict to a single table.
        Validates: Requirements 1.5
        """
        parser = build_parser()
        args = parser.parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users",
        ])
        self.assertEqual(args.table, "users")

    def test_dump_parser_accepts_all_optional_args(self) -> None:
        """Parser accepts --output-dir, --table, --timeout, --format together.
        Validates: Requirements 1.3, 1.5, 1.6
        """
        parser = build_parser()
        args = parser.parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--output-dir", "/tmp/out", "--table", "orders",
            "--timeout", "60", "--format", "json",
        ])
        self.assertEqual(args.output_dir, "/tmp/out")
        self.assertEqual(args.table, "orders")
        self.assertEqual(args.timeout, 60)
        self.assertEqual(args.format, "json")

    def test_dump_parser_accepts_project_url(self) -> None:
        """Parser accepts --project-url as alternative to --project-ref.
        Validates: Requirements 1.1
        """
        parser = build_parser()
        args = parser.parse_args([
            "dump", "--project-url", "https://myproj.supabase.co",
            "--api-key", "testkey",
        ])
        self.assertEqual(args.project_url, "https://myproj.supabase.co")
        self.assertIsNone(args.project_ref)

    # ── Task 6.2: Unit tests for schema discovery behavior ───────────────

    @patch("bad_vibes.cli.read_all_rows")
    @patch("bad_vibes.cli.fetch_live_schema")
    def test_cmd_dump_calls_fetch_live_schema_when_no_table(self, mock_fetch, mock_read) -> None:
        """cmd_dump calls fetch_live_schema when --table not given.
        Validates: Requirements 2.1
        """
        schema = parse_schema(build_schema(), source="fixture.json")
        mock_fetch.return_value = schema
        mock_read.return_value = DumpResult(table="project_invitations", rows=[{"id": "1"}], row_count=1, error=None)

        args = build_parser().parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            cmd_dump(args)

        mock_fetch.assert_called_once()

    @patch("bad_vibes.cli.read_all_rows")
    @patch("bad_vibes.cli.fetch_live_schema")
    def test_cmd_dump_skips_schema_fetch_when_table_given(self, mock_fetch, mock_read) -> None:
        """cmd_dump skips schema fetch when --table given.
        Validates: Requirements 2.2
        """
        mock_read.return_value = DumpResult(table="users", rows=[{"id": "1"}], row_count=1, error=None)

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            cmd_dump(args)

        mock_fetch.assert_not_called()

    @patch("bad_vibes.cli.fetch_live_schema")
    def test_cmd_dump_schema_fetch_failure_prints_error_and_returns_nonzero(self, mock_fetch) -> None:
        """Schema fetch failure prints error to stderr and returns non-zero exit code.
        Validates: Requirements 2.3
        """
        from bad_vibes.supabase import FetchError
        mock_fetch.side_effect = FetchError("connection refused")

        args = build_parser().parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            exit_code = cmd_dump(args)

        self.assertNotEqual(exit_code, 0)
        self.assertIn("connection refused", mock_stderr.getvalue())

    # ── Task 6.3: Unit tests for error handling ──────────────────────────

    @patch("bad_vibes.cli.read_all_rows")
    @patch("bad_vibes.cli.fetch_live_schema")
    def test_http_error_on_table_prints_warning_and_continues(self, mock_fetch, mock_read) -> None:
        """HTTP error on a table prints warning and continues to next table.
        Validates: Requirements 3.4
        """
        schema = parse_schema(build_schema(), source="fixture.json")
        mock_fetch.return_value = schema
        # The schema has one table: project_invitations
        mock_read.return_value = DumpResult(
            table="project_invitations", rows=[], row_count=0,
            error="HTTP 403: permission denied",
        )

        args = build_parser().parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
                exit_code = cmd_dump(args)

        self.assertEqual(exit_code, 0)
        self.assertIn("warning", mock_stderr.getvalue())
        self.assertIn("project_invitations", mock_stderr.getvalue())

    @patch("bad_vibes.cli.read_all_rows")
    @patch("bad_vibes.cli.fetch_live_schema")
    def test_timeout_on_table_prints_warning_and_continues(self, mock_fetch, mock_read) -> None:
        """Timeout on a table prints warning and continues.
        Validates: Requirements 3.5
        """
        schema = parse_schema(build_schema(), source="fixture.json")
        mock_fetch.return_value = schema
        mock_read.return_value = DumpResult(
            table="project_invitations", rows=[], row_count=0,
            error="timeout after 30s reading project_invitations",
        )

        args = build_parser().parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
                exit_code = cmd_dump(args)

        self.assertEqual(exit_code, 0)
        self.assertIn("warning", mock_stderr.getvalue())
        self.assertIn("timeout", mock_stderr.getvalue())

    @patch("bad_vibes.cli.read_all_rows")
    def test_file_write_failure_prints_warning_and_continues(self, mock_read) -> None:
        """File write failure prints warning and continues.
        Validates: Requirements 4.5
        """
        mock_read.return_value = DumpResult(
            table="users", rows=[{"id": "1"}], row_count=1, error=None,
        )

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users",
        ])
        # Point to a non-existent directory to trigger OSError
        args.output_dir = "/nonexistent/path/that/does/not/exist"
        with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
            exit_code = cmd_dump(args)

        self.assertEqual(exit_code, 0)
        self.assertIn("warning", mock_stderr.getvalue())

    @patch("bad_vibes.cli.read_all_rows")
    def test_overwriting_existing_file_works(self, mock_read) -> None:
        """Overwriting existing file works without error.
        Validates: Requirements 4.4
        """
        mock_read.return_value = DumpResult(
            table="users", rows=[{"id": "2"}], row_count=1, error=None,
        )

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            # Create existing file
            existing = Path(tmpdir) / "testref.users.json"
            existing.write_text('[{"id": "old"}]')

            exit_code = cmd_dump(args)

            self.assertEqual(exit_code, 0)
            content = json.loads(existing.read_text())
            self.assertEqual(content, [{"id": "2"}])

    # ── Task 6.4: Unit tests for output format ───────────────────────────

    @patch("bad_vibes.cli.read_all_rows")
    def test_progress_messages_appear_on_stderr_in_text_mode(self, mock_read) -> None:
        """Progress messages appear on stderr in text mode.
        Validates: Requirements 5.1
        """
        mock_read.return_value = DumpResult(
            table="users", rows=[{"id": "1"}], row_count=1, error=None,
        )

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
                cmd_dump(args)

        stderr_output = mock_stderr.getvalue()
        self.assertIn("Dumping: users", stderr_output)

    @patch("bad_vibes.cli.read_all_rows")
    def test_completion_message_includes_table_row_count_file_path(self, mock_read) -> None:
        """Completion message includes table name, row count, file path.
        Validates: Requirements 5.2
        """
        mock_read.return_value = DumpResult(
            table="users", rows=[{"id": "1"}, {"id": "2"}], row_count=2, error=None,
        )

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
                cmd_dump(args)

        stderr_output = mock_stderr.getvalue()
        self.assertIn("users", stderr_output)
        self.assertIn("2 rows", stderr_output)
        self.assertIn("testref.users.json", stderr_output)

    @patch("bad_vibes.cli.read_all_rows")
    @patch("bad_vibes.cli.fetch_live_schema")
    def test_summary_includes_dumped_and_skipped_counts(self, mock_fetch, mock_read) -> None:
        """Summary includes total dumped and skipped counts.
        Validates: Requirements 5.3
        """
        schema = parse_schema(build_schema(), source="fixture.json")
        mock_fetch.return_value = schema
        mock_read.return_value = DumpResult(
            table="project_invitations", rows=[{"id": "1"}], row_count=1, error=None,
        )

        args = build_parser().parse_args(["dump", "--project-ref", "testref", "--api-key", "testkey"])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
                cmd_dump(args)

        stderr_output = mock_stderr.getvalue()
        self.assertIn("1 tables dumped", stderr_output)
        self.assertIn("0 tables skipped", stderr_output)

    @patch("bad_vibes.cli.read_all_rows")
    def test_format_json_produces_valid_json_on_stdout(self, mock_read) -> None:
        """--format json produces valid JSON on stdout with required fields.
        Validates: Requirements 6.1, 6.2
        """
        mock_read.return_value = DumpResult(
            table="users", rows=[{"id": "1"}], row_count=1, error=None,
        )

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users", "--format", "json",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
                cmd_dump(args)

        output = json.loads(mock_stdout.getvalue())
        self.assertIn("project_name", output)
        self.assertIn("output_dir", output)
        self.assertIn("tables_dumped", output)
        self.assertIn("tables_skipped", output)
        self.assertIn("results", output)
        self.assertEqual(output["tables_dumped"], 1)
        self.assertEqual(len(output["results"]), 1)
        result = output["results"][0]
        self.assertIn("table", result)
        self.assertIn("row_count", result)
        self.assertIn("file", result)
        self.assertIn("error", result)

    @patch("bad_vibes.cli.read_all_rows")
    def test_format_text_produces_no_stdout_output(self, mock_read) -> None:
        """--format text produces no stdout output.
        Validates: Requirements 6.3
        """
        mock_read.return_value = DumpResult(
            table="users", rows=[{"id": "1"}], row_count=1, error=None,
        )

        args = build_parser().parse_args([
            "dump", "--project-ref", "testref", "--api-key", "testkey",
            "--table", "users", "--format", "text",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            args.output_dir = tmpdir
            with patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
                with patch("sys.stderr", new_callable=io.StringIO):
                    cmd_dump(args)

        self.assertEqual(mock_stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
