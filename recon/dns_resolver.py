"""DNS resolution for discovered hosts using ``dnsx``.

The resolver queries A, AAAA and CNAME records for a batch of hostnames and
returns a :class:`~recon.models.DNSRecord` for every input host.  Hosts that do
not resolve are still present in the result with ``resolved=False`` so the
pipeline can distinguish "no IP address" from "never queried".
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable, Sequence

from .models import DNSRecord, normalize_hostname

log = logging.getLogger(__name__)

__all__ = ["DNSResolver", "DNSResolverError"]


class DNSResolverError(RuntimeError):
    """Raised when the DNS resolver cannot produce results."""


@dataclass
class _ProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class DNSResolver:
    """Batch DNS resolution backed by the ``dnsx`` CLI."""

    def __init__(
        self,
        binary: str = "dnsx",
        timeout: float = 120.0,
        threads: int = 100,
        rate_limit: int | None = None,
        resolvers: Sequence[str] | None = None,
        extra_args: Sequence[str] | None = None,
    ) -> None:
        self.binary = binary
        self.timeout = float(timeout)
        self.threads = int(threads)
        self.rate_limit = rate_limit
        self.resolvers = list(resolvers) if resolvers else None
        self.extra_args = list(extra_args) if extra_args else []

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def build_command(self) -> list[str]:
        """Build the dnsx command line."""

        cmd = [
            self.binary,
            "-silent",
            "-json",
            "-a",
            "-aaaa",
            "-cname",
            "-duc",
            "-t",
            str(self.threads),
        ]
        if self.rate_limit is not None:
            cmd.extend(["-rl", str(int(self.rate_limit))])
        if self.resolvers:
            cmd.extend(["-r", ",".join(self.resolvers)])
        cmd.extend(self.extra_args)
        return cmd

    def resolve(self, hosts: Iterable[str]) -> dict[str, DNSRecord]:
        """Resolve ``hosts`` and return a record for each normalized host."""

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
            raise DNSResolverError(f"dnsx binary {self.binary!r} not found") from exc

        parsed = self._parse_output(result.stdout)

        if result.timed_out:
            if not parsed:
                raise DNSResolverError(f"dnsx timed out after {self.timeout:g}s")
            log.warning(
                "dnsx timed out after %gs; using %d partial DNS result(s)",
                self.timeout,
                len(parsed),
            )

        if result.returncode != 0:
            if not parsed:
                detail = result.stderr.strip() or f"exit code {result.returncode}"
                raise DNSResolverError(f"dnsx failed: {detail}")
            log.warning(
                "dnsx exited with code %s; using %d partial DNS result(s)",
                result.returncode,
                len(parsed),
            )

        records: dict[str, DNSRecord] = {}
        for host in normalized:
            records[host] = parsed.get(host, DNSRecord(host=host))
        log.debug(
            "Resolved %d of %d host(s) to IP addresses",
            sum(1 for record in records.values() if record.resolved),
            len(records),
        )
        return records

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
    def _parse_output(stdout: str) -> dict[str, DNSRecord]:
        records: dict[str, DNSRecord] = {}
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

            host = normalize_hostname(data.get("host"))
            if host is None:
                continue

            record = DNSRecord(
                host=host,
                a=_as_str_list(data.get("a")),
                aaaa=_as_str_list(data.get("aaaa")),
                cname=_as_str_list(data.get("cname")),
                status_code=(
                    str(data["status_code"])
                    if data.get("status_code") is not None
                    else None
                ),
                ttl=data.get("ttl"),
            )

            # dnsx normally emits one line per host; merge defensively if not.
            existing = records.get(host)
            if existing is None:
                records[host] = record
            else:
                existing.a = _dedupe([*existing.a, *record.a])
                existing.aaaa = _dedupe([*existing.aaaa, *record.aaaa])
                existing.cname = _dedupe([*existing.cname, *record.cname])
                existing.resolved = bool(existing.a or existing.aaaa)
                if existing.status_code is None:
                    existing.status_code = record.status_code
                if existing.ttl is None:
                    existing.ttl = record.ttl
        return records


def _as_str_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item is not None and str(item) != ""]
    return []


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result
