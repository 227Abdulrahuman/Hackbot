"""Asset discovery and inventory pipeline.

Stages:
1. Consolidate subdomains from all selected discovery providers (deduplicated).
2. Resolve each hostname with dnsx to determine which resolve to IP addresses.
3. Probe resolved hosts over HTTP and HTTPS with httpx-toolkit.
4. Produce a single :class:`~recon.models.Inventory` (JSON-serializable).

Stage failures are recorded on the inventory (``errors``) rather than aborting
the whole run, so partially successful recon is still usable.
"""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Sequence

from .dns_resolver import DNSResolver
from .http_checker import HTTPChecker
from .models import Asset, DNSRecord, Inventory, normalize_domain
from .persistence import ReconStore, default_db_path
from .providers import DiscoveryProvider, consolidate_discovery

log = logging.getLogger(__name__)

__all__ = ["ReconPipeline", "run_recon", "format_summary", "main"]


class ReconPipeline:
    """Orchestrates discovery, DNS resolution, and HTTP probing."""

    def __init__(
        self,
        providers: Sequence[str | DiscoveryProvider] | None = None,
        resolver: DNSResolver | None = None,
        checker: HTTPChecker | None = None,
        store: ReconStore | None = None,
    ) -> None:
        self.providers = list(providers) if providers is not None else None
        self.resolver = resolver if resolver is not None else DNSResolver()
        self.checker = checker if checker is not None else HTTPChecker()
        self.store = store
        self.last_run_id: int | None = None

    def run(
        self,
        domain: str,
        *,
        store: ReconStore | None = None,
    ) -> Inventory:
        """Run the full recon pipeline for ``domain`` and return an inventory.

        When a :class:`ReconStore` is configured (on the pipeline or passed to
        this call), run-level statistics/errors are always persisted, and
        detailed records are stored for every asset whose DNS resolved to at
        least one IP address (including DNS-only hosts without an HTTP/HTTPS
        service).  Unresolved hosts contribute only to run aggregates.  JSON
        output remains optional and is never written unless requested.
        """

        normalized_domain = normalize_domain(domain)
        errors: dict[str, str] = {}

        # Stage 1: discovery + consolidation/de-duplication.
        outcome = consolidate_discovery(normalized_domain, self.providers)
        for provider_name, message in outcome.errors.items():
            errors[f"provider:{provider_name}"] = message

        consolidated = outcome.subdomains
        hosts = sorted(consolidated)

        # Stage 2: DNS resolution.
        dns_records: dict[str, DNSRecord] = {}
        if hosts:
            try:
                dns_records = self.resolver.resolve(hosts)
            except Exception as exc:
                log.warning("DNS resolution failed: %s", exc)
                errors["dns"] = str(exc) or exc.__class__.__name__
            # Ensure every consolidated host has a record, even on failure.
            for host in hosts:
                if host not in dns_records:
                    dns_records[host] = DNSRecord(host=host)

        resolved_hosts = sorted(
            host for host, record in dns_records.items() if record.resolved
        )

        # Stage 3: HTTP/HTTPS probing (only hosts that resolved to IPs).
        services_by_host: dict[str, list] = {}
        if resolved_hosts:
            try:
                services_by_host = self.checker.check(resolved_hosts)
            except Exception as exc:
                log.warning("HTTP probing failed: %s", exc)
                errors["http"] = str(exc) or exc.__class__.__name__

        # Stage 4: build the consolidated inventory.
        assets = [
            Asset(
                host=host,
                sources=sorted(consolidated[host]),
                dns=dns_records.get(host) or DNSRecord(host=host),
                services=services_by_host.get(host, []),
            )
            for host in hosts
        ]

        inventory = Inventory(
            domain=normalized_domain,
            assets=assets,
            providers=list(outcome.providers),
            errors=errors,
        )

        effective_store = store if store is not None else self.store
        if effective_store is not None:
            self.last_run_id = effective_store.save_inventory(inventory)
        else:
            self.last_run_id = None
        return inventory


def run_recon(
    domain: str,
    *,
    providers: Sequence[str | DiscoveryProvider] | None = None,
    resolver: DNSResolver | None = None,
    checker: HTTPChecker | None = None,
    store: ReconStore | None = None,
) -> Inventory:
    """Convenience wrapper for running :class:`ReconPipeline` once."""

    return ReconPipeline(
        providers=providers,
        resolver=resolver,
        checker=checker,
        store=store,
    ).run(domain)


def format_summary(inventory: Inventory) -> str:
    """Render a human-readable summary of an inventory."""

    summary = inventory.summary()
    lines = [
        f"Domain: {inventory.domain}",
        f"Providers: {', '.join(inventory.providers) or '-'}",
        (
            f"Subdomains: {summary['subdomains']} "
            f"(resolved: {summary['resolved']}, unresolved: {summary['unresolved']})"
        ),
        (
            f"Web services: {summary['services']} on {summary['web_hosts']} host(s) "
            f"(http: {summary['http_services']}, https: {summary['https_services']})"
        ),
    ]
    if inventory.errors:
        lines.append("Errors:")
        for stage, message in inventory.errors.items():
            lines.append(f"  - {stage}: {message}")

    lines.append("Assets:")
    if not inventory.assets:
        lines.append("  (none)")
    for asset in inventory.assets:
        ips = ", ".join(asset.ips) if asset.ips else "unresolved"
        sources = ", ".join(asset.sources) or "-"
        lines.append(f"  {asset.host} [{ips}] (sources: {sources})")
        for service in asset.services:
            status = (
                str(service.status_code)
                if service.status_code is not None
                else "?"
            )
            details = []
            if service.title:
                details.append(f"title={service.title!r}")
            if service.webserver:
                details.append(f"server={service.webserver}")
            if service.tech:
                details.append(f"tech={','.join(service.tech)}")
            suffix = f" ({'; '.join(details)})" if details else ""
            lines.append(f"      {service.url} -> {status}{suffix}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m recon.pipeline",
        description=(
            "Discover subdomains, resolve DNS, and probe HTTP/HTTPS services "
            "for a target domain."
        ),
    )
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="Optionally write the inventory JSON to FILE",
    )
    parser.add_argument(
        "--db",
        metavar="PATH",
        default=None,
        help=(
            "SQLite database path for run reporting "
            "(default: $HACKBOT_DB or project hackbot.db)"
        ),
    )
    parser.add_argument(
        "--no-db",
        action="store_true",
        help="Do not persist this run to SQLite",
    )
    parser.add_argument(
        "--provider",
        action="append",
        dest="providers",
        metavar="NAME",
        help="Discovery provider to use (repeatable; default: all registered)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the full inventory JSON to stdout instead of a summary",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``python -m recon.pipeline``."""

    parser = _build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    pipeline = ReconPipeline(providers=args.providers)
    try:
        inventory = pipeline.run(args.domain)
    except (ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not args.no_db:
        store = ReconStore(args.db if args.db is not None else default_db_path())
        run_id = store.save_inventory(inventory)
        print(
            f"Stored recon run #{run_id} in {store.db_path}",
            file=sys.stderr,
        )

    # Permanent JSON output is optional: only written when --output is given.
    if args.output:
        saved = inventory.save(args.output)
        log.info("Inventory saved to %s", saved)

    if args.json:
        print(inventory.to_json())
    else:
        print(format_summary(inventory))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
