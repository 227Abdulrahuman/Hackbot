"""HTTP/HTTPS service probing using ``httpx-toolkit``.

Probes each supplied hostname over both HTTP and HTTPS (``-nf`` disables
httpx's protocol fallback so both schemes are reported when available) and
returns the live web services grouped by host.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable, Sequence
from urllib.parse import urlsplit

from .models import HTTPService, normalize_hostname

log = logging.getLogger(__name__)

__all__ = ["HTTPChecker", "HTTPCheckerError"]


class HTTPCheckerError(RuntimeError):
    """Raised when the HTTP checker cannot produce results."""


@dataclass
class _ProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class HTTPChecker:
    """HTTP/HTTPS probing backed by the ``httpx-toolkit`` CLI."""

    def __init__(
        self,
        binary: str = "httpx-toolkit",
        timeout: float = 180.0,
        threads: int = 50,
        rate_limit: int | None = None,
        retries: int | None = None,
        request_timeout: int | None = None,
        extra_args: Sequence[str] | None = None,
    ) -> None:
        self.binary = binary
        self.timeout = float(timeout)
        self.threads = int(threads)
        self.rate_limit = rate_limit
        self.retries = retries
        self.request_timeout = request_timeout
        self.extra_args = list(extra_args) if extra_args else []

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def build_command(self) -> list[str]:
        """Build the httpx-toolkit command line."""

        cmd = [
            self.binary,
            "-silent",
            "-json",
            "-sc",
            "-title",
            "-cl",
            "-ct",
            "-td",
            "-web-server",
            "-ip",
            "-cdn",
            "-location",
            "-nf",
            "-t",
            str(self.threads),
        ]
        if self.rate_limit is not None:
            cmd.extend(["-rl", str(int(self.rate_limit))])
        if self.retries is not None:
            cmd.extend(["-retries", str(int(self.retries))])
        if self.request_timeout is not None:
            cmd.extend(["-timeout", str(int(self.request_timeout))])
        cmd.extend(self.extra_args)
        return cmd

    def check(self, hosts: Iterable[str]) -> dict[str, list[HTTPService]]:
        """Probe ``hosts`` and return live services grouped by hostname."""

        normalized: list[str] = []
        seen: set[str] = set()
        for raw_host in hosts:
            host = normalize_hostname(raw_host)
            if host is None or host in seen:
                continue
            seen.add(host)
            normalized.append(host)

        if not normalized:
            return {}

        cmd = self.build_command()
        log.debug("Running %s for %d host(s)", " ".join(cmd), len(normalized))

        try:
            result = self._run_command(cmd, normalized)
        except FileNotFoundError as exc:
            raise HTTPCheckerError(
                f"httpx-toolkit binary {self.binary!r} not found"
            ) from exc

        services_by_host, json_lines = self._parse_output(result.stdout, set(normalized))

        if result.timed_out:
            if json_lines == 0:
                raise HTTPCheckerError(
                    f"httpx-toolkit timed out after {self.timeout:g}s"
                )
            log.warning(
                "httpx-toolkit timed out after %gs; using %d partial web service(s)",
                self.timeout,
                sum(len(items) for items in services_by_host.values()),
            )

        if result.returncode != 0:
            if json_lines == 0:
                detail = result.stderr.strip() or f"exit code {result.returncode}"
                raise HTTPCheckerError(f"httpx-toolkit failed: {detail}")
            log.warning(
                "httpx-toolkit exited with code %s; using partial results",
                result.returncode,
            )

        return services_by_host

    def _run_command(self, cmd: list[str], hosts: Sequence[str]) -> _ProcessResult:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stdin_data = "\n".join(hosts) + "\n"
        timed_out = False
        try:
            stdout, stderr = proc.communicate(input=stdin_data, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            stdout, stderr = proc.communicate()
        return _ProcessResult(
            returncode=proc.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            timed_out=timed_out,
        )

    @staticmethod
    def _parse_output(
        stdout: str, requested_hosts: set[str]
    ) -> tuple[dict[str, list[HTTPService]], int]:
        grouped: dict[str, dict[str, HTTPService]] = {}
        json_lines = 0

        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            json_lines += 1

            if data.get("failed"):
                continue

            url = data.get("url")
            if not isinstance(url, str) or not url:
                continue

            host = normalize_hostname(data.get("host") or data.get("input"))
            if host is None:
                parsed_host = normalize_hostname(urlsplit(url).hostname)
                host = parsed_host
            if host is None or host not in requested_hosts:
                continue

            scheme = data.get("scheme")
            if not isinstance(scheme, str) or not scheme:
                scheme = urlsplit(url).scheme or "https"

            service = HTTPService(
                host=host,
                url=url,
                scheme=scheme,
                port=_to_int(data.get("port")),
                status_code=_to_int(data.get("status_code")),
                title=data.get("title") if isinstance(data.get("title"), str) else None,
                content_length=_to_int(data.get("content_length")),
                content_type=(
                    data.get("content_type")
                    if isinstance(data.get("content_type"), str)
                    else None
                ),
                webserver=(
                    data.get("webserver")
                    if isinstance(data.get("webserver"), str)
                    else None
                ),
                tech=_str_list(data.get("tech")),
                ip=(
                    data.get("host_ip")
                    if isinstance(data.get("host_ip"), str)
                    else None
                ),
                cdn_name=(
                    data.get("cdn_name")
                    if isinstance(data.get("cdn_name"), str)
                    else None
                ),
                cdn_type=(
                    data.get("cdn_type")
                    if isinstance(data.get("cdn_type"), str)
                    else None
                ),
                location=(
                    data.get("location")
                    if isinstance(data.get("location"), str)
                    else None
                ),
            )
            grouped.setdefault(host, {})[service.url] = service

        result: dict[str, list[HTTPService]] = {}
        for host, by_url in grouped.items():
            services = sorted(
                by_url.values(),
                key=lambda s: (s.scheme, s.port if s.port is not None else 0, s.url),
            )
            result[host] = services
        return result, json_lines


def _to_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _str_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item is not None and str(item) != ""]
    return []
