from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from typing import Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen


SUPABASE_URL_RE = re.compile(r"https://([a-z0-9-]+)\.supabase\.co", re.IGNORECASE)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
CREATE_CLIENT_RE = re.compile(
    r"createClient\s*\(\s*['\"](?P<url>https://[a-z0-9-]+\.supabase\.co)['\"]\s*,\s*['\"](?P<key>eyJ[^'\"]+)['\"]",
    re.IGNORECASE,
)


class DiscoveryError(RuntimeError):
    """Raised when discovery cannot complete."""


@dataclass(slots=True)
class ScriptAsset:
    kind: str
    source: str
    content: str


@dataclass(slots=True)
class DiscoveryFinding:
    project_ref: str | None
    project_url: str | None
    api_key: str | None
    source: str
    source_kind: str
    indicator: str
    confidence: str
    snippet: str

    def to_dict(self) -> dict[str, str | None]:
        return asdict(self)


@dataclass(slots=True)
class SkippedScript:
    url: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"url": self.url, "reason": self.reason}


@dataclass(slots=True)
class DiscoveryReport:
    url: str
    assets_scanned: int
    findings: list[DiscoveryFinding]
    skipped_scripts: list[SkippedScript] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "assets_scanned": self.assets_scanned,
            "findings": [finding.to_dict() for finding in self.findings],
            "skipped_scripts": [s.to_dict() for s in self.skipped_scripts],
        }


class ScriptCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.script_urls: list[str] = []
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._current_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        self._in_script = True
        self._current_parts = []
        attr_map = dict(attrs)
        src = attr_map.get("src")
        if src:
            self.script_urls.append(src)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "script":
            return
        if self._in_script:
            content = "".join(self._current_parts).strip()
            if content:
                self.inline_scripts.append(content)
        self._in_script = False
        self._current_parts = []


def discover_supabase(
    *,
    url: str,
    timeout_seconds: int = 20,
    max_scripts: int = 20,
    max_bytes: int = 5_000_000,
) -> DiscoveryReport:
    html = fetch_text(url=url, timeout_seconds=timeout_seconds, max_bytes=max_bytes)
    collector = ScriptCollector()
    collector.feed(html)

    assets: list[ScriptAsset] = []
    for index, script in enumerate(collector.inline_scripts, start=1):
        assets.append(ScriptAsset(kind="inline", source=f"{url}#inline-script-{index}", content=script))

    skipped_scripts: list[SkippedScript] = []
    external_urls = dedupe(urljoin(url, script_url) for script_url in collector.script_urls)
    for script_url in external_urls[:max_scripts]:
        try:
            content = fetch_text(url=script_url, timeout_seconds=timeout_seconds, max_bytes=max_bytes)
        except DiscoveryError as exc:
            skipped_scripts.append(SkippedScript(url=script_url, reason=str(exc)))
            continue
        assets.append(ScriptAsset(kind="external", source=script_url, content=content))

    findings = scan_assets_for_supabase(assets)
    return DiscoveryReport(url=url, assets_scanned=len(assets), findings=findings, skipped_scripts=skipped_scripts)


def fetch_text(*, url: str, timeout_seconds: int, max_bytes: int) -> str:
    request = Request(
        url=url,
        headers={
            "User-Agent": "supabase-schema-validator/0.1",
            "Accept": "text/html,application/javascript,text/javascript,application/json;q=0.9,*/*;q=0.8",
        },
        method="GET",
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            raw = response.read(max_bytes + 1)
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise DiscoveryError(f"HTTP {exc.code} while fetching {url}: {body[:160]}") from exc
    except URLError as exc:
        raise DiscoveryError(f"Could not reach {url}: {exc.reason}") from exc

    if len(raw) > max_bytes:
        raise DiscoveryError(f"Response exceeded max size for {url}")
    return raw.decode("utf-8", errors="replace")


def scan_assets_for_supabase(assets: Iterable[ScriptAsset]) -> list[DiscoveryFinding]:
    findings: list[DiscoveryFinding] = []
    seen: set[tuple[str | None, str | None, str, str]] = set()
    for asset in assets:
        content = asset.content
        high_conf_pairs: set[tuple[str | None, str | None]] = set()

        for match in CREATE_CLIENT_RE.finditer(content):
            project_url = match.group("url")
            api_key = match.group("key")
            project_ref = extract_project_ref(project_url)
            high_conf_pairs.add((project_ref, api_key))
            key = (project_ref, api_key, asset.source, "createClient")
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                DiscoveryFinding(
                    project_ref=project_ref,
                    project_url=project_url,
                    api_key=api_key,
                    source=asset.source,
                    source_kind=asset.kind,
                    indicator="createClient",
                    confidence="high",
                    snippet=make_snippet(content, match.start(), match.end()),
                )
            )

        url_matches = list(SUPABASE_URL_RE.finditer(content))
        key_matches = list(JWT_RE.finditer(content))

        if url_matches and key_matches:
            for url_match in url_matches[:3]:
                project_url = url_match.group(0)
                project_ref = url_match.group(1)
                for key_match in key_matches[:3]:
                    api_key = key_match.group(0)
                    if (project_ref, api_key) in high_conf_pairs:
                        continue
                    key = (project_ref, api_key, asset.source, "supabase_url+jwt")
                    if key in seen:
                        continue
                    seen.add(key)
                    start = min(url_match.start(), key_match.start())
                    end = max(url_match.end(), key_match.end())
                    findings.append(
                        DiscoveryFinding(
                            project_ref=project_ref,
                            project_url=project_url,
                            api_key=api_key,
                            source=asset.source,
                            source_kind=asset.kind,
                            indicator="supabase_url+jwt",
                            confidence="medium",
                            snippet=make_snippet(content, start, end),
                        )
                    )

        elif url_matches:
            for url_match in url_matches[:3]:
                project_url = url_match.group(0)
                project_ref = url_match.group(1)
                key = (project_ref, None, asset.source, "supabase_url")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    DiscoveryFinding(
                        project_ref=project_ref,
                        project_url=project_url,
                        api_key=None,
                        source=asset.source,
                        source_kind=asset.kind,
                        indicator="supabase_url",
                        confidence="low",
                        snippet=make_snippet(content, url_match.start(), url_match.end()),
                    )
                )

    return findings


def extract_project_ref(project_url: str) -> str | None:
    match = SUPABASE_URL_RE.search(project_url)
    return match.group(1) if match else None


def make_snippet(content: str, start: int, end: int, radius: int = 100) -> str:
    left = max(0, start - radius)
    right = min(len(content), end + radius)
    snippet = content[left:right].replace("\n", " ").replace("\r", " ")
    return " ".join(snippet.split())


def dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        normalized = normalize_asset_url(value)
        if normalized in seen:
            continue
        seen.add(normalized)
        ordered.append(value)
    return ordered


def normalize_asset_url(url: str) -> str:
    parsed = urlparse(url)
    normalized_path = parsed.path or "/"
    return f"{parsed.scheme}://{parsed.netloc}{normalized_path}"
