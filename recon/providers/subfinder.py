"""Subfinder discovery provider.

Runs ``subfinder`` (passive subdomain enumeration) and parses its JSONL output.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from dataclasses import dataclass
from typing import Sequence

from ..models import is_in_scope, normalize_domain, normalize_hostname
from . import DiscoveryProvider, ProviderError

log = logging.getLogger(__name__)

__all__ = ["SubfinderProvider"]


@dataclass
class _ProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class SubfinderProvider(DiscoveryProvider):
    """Discovery provider backed by the ``subfinder`` CLI."""

    name = "subfinder"

    def __init__(
        self,
        binary: str = "subfinder",
        timeout: float = 120.0,
        sources: Sequence[str] | None = None,
        all_sources: bool = False,
        max_time: int | None = None,
        extra_args: Sequence[str] | None = None,
    ) -> None:
        self.binary = binary
        self.timeout = float(timeout)
        self.sources = list(sources) if sources else None
        self.all_sources = bool(all_sources)
        self.max_time = max_time
        self.extra_args = list(extra_args) if extra_args else []

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def build_command(self, domain: str) -> list[str]:
        """Build the subfinder command line for ``domain``."""

        cmd = [self.binary, "-d", domain, "-silent", "-json", "-duc"]
        if self.all_sources:
            cmd.append("-all")
        if self.sources:
            for source in self.sources:
                cmd.extend(["-s", source])
        if self.max_time is not None:
            cmd.extend(["-max-time", str(int(self.max_time))])
        cmd.extend(self.extra_args)
        return cmd

    def discover(self, domain: str) -> set[str]:
        """Run subfinder and return the in-scope hostnames it reports."""

        normalized_domain = normalize_domain(domain)
        cmd = self.build_command(normalized_domain)
        log.debug("Running %s", " ".join(cmd))

        try:
            result = self._run_command(cmd)
        except FileNotFoundError as exc:
            raise ProviderError(
                f"subfinder binary {self.binary!r} not found"
            ) from exc

        hosts = self._parse_output(result.stdout, normalized_domain)

        if result.timed_out:
            if not hosts:
                raise ProviderError(
                    f"subfinder timed out after {self.timeout:g}s"
                )
            log.warning(
                "subfinder timed out after %gs; using %d partial result(s)",
                self.timeout,
                len(hosts),
            )

        if result.returncode != 0:
            if not hosts:
                detail = result.stderr.strip() or f"exit code {result.returncode}"
                raise ProviderError(f"subfinder failed: {detail}")
            log.warning(
                "subfinder exited with code %s; using %d partial result(s)",
                result.returncode,
                len(hosts),
            )

        return hosts

    def _run_command(self, cmd: list[str]) -> _ProcessResult:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout)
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
    def _parse_output(stdout: str, domain: str) -> set[str]:
        hosts: set[str] = set()
        for raw_line in stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            host: str | None = None
            if line.startswith("{"):
                try:
                    data = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    data = None
                if isinstance(data, dict):
                    candidate = data.get("host") or data.get("input") or ""
                    if isinstance(candidate, str):
                        host = normalize_hostname(candidate)
            else:
                host = normalize_hostname(line)

            if host and is_in_scope(host, domain):
                hosts.add(host)
        return hosts
