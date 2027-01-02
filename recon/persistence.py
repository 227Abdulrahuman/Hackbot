"""SQLite persistence for recon discovery run reporting.

Every run stores aggregate statistics and error information.  Detailed records
(asset rows, resolved IP addresses, observed HTTP/HTTPS services) are stored
for **reportable** assets: assets whose DNS resolved to at least one IP
address.  This includes DNS-only assets that expose no HTTP/HTTPS service.
Hosts whose DNS does not resolve are not stored individually; they are
represented only in the run's aggregate statistics.

The schema lives in ``schema.sql`` at the project root.  The new tables are
strictly additive; existing Hackbot tables are not modified.  Frontend display
should query the ``v_recon_frontend_*`` views, which expose every stored
(resolved) asset.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

from .models import Asset, DNSRecord, HTTPService, Inventory

__all__ = [
    "SCHEMA_PATH",
    "default_db_path",
    "ReconStore",
]

log = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = PROJECT_ROOT / "schema.sql"

_HTTP_SCHEMES = ("http", "https")


def _is_reportable(asset: Asset) -> bool:
    """Return True when ``asset`` should be stored as a detailed record.

    An asset qualifies whenever its DNS resolved to at least one IP address,
    regardless of whether an HTTP/HTTPS service was observed.  Unresolved hosts
    are excluded from detailed storage.
    """

    return bool(asset.resolved and asset.ips)


def default_db_path() -> Path:
    """Return ``$HACKBOT_DB`` when set, else the project's ``hackbot.db``."""

    env_path = os.environ.get("HACKBOT_DB")
    if env_path:
        return Path(env_path)
    return PROJECT_ROOT / "hackbot.db"


def _load_json_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None and str(item) != ""]
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return []
        if isinstance(decoded, list):
            return [
                str(item)
                for item in decoded
                if item is not None and str(item) != ""
            ]
    return []


class ReconStore:
    """Read/write access to recon discovery run reporting tables."""

    def __init__(
        self,
        db_path: str | os.PathLike[str] | None = None,
        *,
        initialize: bool = True,
        schema_path: str | os.PathLike[str] | None = None,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.schema_path = (
            Path(schema_path) if schema_path is not None else SCHEMA_PATH
        )
        if initialize:
            self.initialize()

    # ------------------------------------------------------------------
    # Schema / connections
    # ------------------------------------------------------------------

    def connect(self) -> sqlite3.Connection:
        """Open a connection with foreign keys enabled."""

        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self) -> None:
        """Apply ``schema.sql`` (idempotent; only adds missing objects)."""

        script = self.schema_path.read_text(encoding="utf-8")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self.connect()
        try:
            conn.executescript(script)
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Writing inventories
    # ------------------------------------------------------------------

    def save_inventory(self, inventory: Inventory) -> int:
        """Persist ``inventory`` as a new recon run and return its run id.

        Run-level aggregate statistics and errors are always stored.  Detailed
        asset rows (host, DNS/IPs, HTTP/HTTPS services) are written for every
        reportable asset: assets whose DNS resolved to at least one IP address,
        including DNS-only assets with no HTTP/HTTPS service.  Unresolved hosts
        are not stored individually.  The run is written atomically.
        """

        summary = inventory.summary()
        conn = self.connect()
        stored_assets = 0
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO recon_runs (
                        domain, generated_at, providers,
                        subdomains, resolved, unresolved, web_hosts,
                        http_hosts, https_hosts,
                        http_services, https_services, services
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inventory.domain,
                        inventory.generated_at,
                        json.dumps(list(inventory.providers)),
                        summary["subdomains"],
                        summary["resolved"],
                        summary["unresolved"],
                        summary["web_hosts"],
                        summary["http_hosts"],
                        summary["https_hosts"],
                        summary["http_services"],
                        summary["https_services"],
                        summary["services"],
                    ),
                )
                run_id = int(cursor.lastrowid)

                for stage, message in inventory.errors.items():
                    conn.execute(
                        """
                        INSERT INTO recon_run_errors (run_id, stage, message)
                        VALUES (?, ?, ?)
                        """,
                        (run_id, str(stage), str(message)),
                    )

                for asset in inventory.assets:
                    if not _is_reportable(asset):
                        continue
                    dns = asset.dns
                    cursor = conn.execute(
                        """
                        INSERT INTO recon_assets (
                            run_id, host, sources, resolved,
                            dns_status_code, dns_ttl, cnames
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            asset.host,
                            json.dumps(list(asset.sources)),
                            1 if asset.resolved else 0,
                            dns.status_code if dns else None,
                            dns.ttl if dns else None,
                            json.dumps(list(dns.cname) if dns else []),
                        ),
                    )
                    asset_id = int(cursor.lastrowid)
                    stored_assets += 1

                    if dns is not None:
                        for ip in dns.a:
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO recon_asset_ips
                                    (asset_id, ip, record_type)
                                VALUES (?, ?, 'A')
                                """,
                                (asset_id, ip),
                            )
                        for ip in dns.aaaa:
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO recon_asset_ips
                                    (asset_id, ip, record_type)
                                VALUES (?, ?, 'AAAA')
                                """,
                                (asset_id, ip),
                            )

                    for service in asset.services:
                        if service.scheme not in _HTTP_SCHEMES:
                            # Only HTTP/HTTPS services are persisted; a
                            # resolved host with other service types is still
                            # stored as an asset record without service rows.
                            continue
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO recon_http_services (
                                asset_id, url, scheme, port, status_code, title,
                                content_length, content_type, webserver, tech,
                                ip, cdn_name, cdn_type, location
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                asset_id,
                                service.url,
                                service.scheme,
                                service.port,
                                service.status_code,
                                service.title,
                                service.content_length,
                                service.content_type,
                                service.webserver,
                                json.dumps(list(service.tech)),
                                service.ip,
                                service.cdn_name,
                                service.cdn_type,
                                service.location,
                            ),
                        )
            log.debug(
                "Stored recon run %d: %d of %d asset(s) as detailed records",
                run_id,
                stored_assets,
                len(inventory.assets),
            )
            return run_id
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Reading inventories / runs
    # ------------------------------------------------------------------

    def load_inventory(self, run_id: int) -> Inventory:
        """Rebuild the detailed :class:`Inventory` stored for ``run_id``.

        Detailed records are persisted for every resolved asset (including
        DNS-only hosts), so the returned inventory contains those assets.
        Run-level aggregate statistics and errors can be read with
        :meth:`get_run`.
        """

        conn = self.connect()
        try:
            run = conn.execute(
                "SELECT * FROM recon_runs WHERE id = ?", (int(run_id),)
            ).fetchone()
            if run is None:
                raise ValueError(f"Recon run {run_id} not found")

            errors = {
                str(row["stage"]): str(row["message"])
                for row in conn.execute(
                    """
                    SELECT stage, message FROM recon_run_errors
                    WHERE run_id = ? ORDER BY stage
                    """,
                    (int(run_id),),
                )
            }

            assets: list[Asset] = []
            for asset_row in conn.execute(
                "SELECT * FROM recon_assets WHERE run_id = ? ORDER BY host",
                (int(run_id),),
            ):
                asset_id = int(asset_row["id"])
                ips = conn.execute(
                    """
                    SELECT ip, record_type FROM recon_asset_ips
                    WHERE asset_id = ? ORDER BY id
                    """,
                    (asset_id,),
                ).fetchall()
                a_records = [str(r["ip"]) for r in ips if r["record_type"] == "A"]
                aaaa_records = [
                    str(r["ip"]) for r in ips if r["record_type"] == "AAAA"
                ]

                dns = DNSRecord(
                    host=str(asset_row["host"]),
                    a=a_records,
                    aaaa=aaaa_records,
                    cname=_load_json_list(asset_row["cnames"]),
                    status_code=asset_row["dns_status_code"],
                    ttl=asset_row["dns_ttl"],
                )

                services = [
                    HTTPService(
                        host=str(asset_row["host"]),
                        url=str(svc["url"]),
                        scheme=str(svc["scheme"]),
                        port=svc["port"],
                        status_code=svc["status_code"],
                        title=svc["title"],
                        content_length=svc["content_length"],
                        content_type=svc["content_type"],
                        webserver=svc["webserver"],
                        tech=_load_json_list(svc["tech"]),
                        ip=svc["ip"],
                        cdn_name=svc["cdn_name"],
                        cdn_type=svc["cdn_type"],
                        location=svc["location"],
                    )
                    for svc in conn.execute(
                        """
                        SELECT * FROM recon_http_services
                        WHERE asset_id = ?
                        ORDER BY scheme, COALESCE(port, 0), url
                        """,
                        (asset_id,),
                    )
                ]

                assets.append(
                    Asset(
                        host=str(asset_row["host"]),
                        sources=_load_json_list(asset_row["sources"]),
                        dns=dns,
                        services=services,
                    )
                )

            return Inventory(
                domain=str(run["domain"]),
                assets=assets,
                generated_at=str(run["generated_at"]),
                providers=_load_json_list(run["providers"]),
                errors=errors,
            )
        finally:
            conn.close()

    def get_run(self, run_id: int) -> dict[str, Any]:
        """Return stored aggregate statistics and errors for ``run_id``."""

        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT * FROM recon_runs WHERE id = ?", (int(run_id),)
            ).fetchone()
            if row is None:
                raise ValueError(f"Recon run {run_id} not found")
            item = dict(row)
            item["providers"] = _load_json_list(item.get("providers"))
            item["errors"] = {
                str(err["stage"]): str(err["message"])
                for err in conn.execute(
                    """
                    SELECT stage, message FROM recon_run_errors
                    WHERE run_id = ? ORDER BY stage
                    """,
                    (int(run_id),),
                )
            }
            return item
        finally:
            conn.close()

    def list_runs(self, domain: str | None = None) -> list[dict[str, Any]]:
        """Return recon run rows (newest first) with parsed providers/errors."""

        conn = self.connect()
        try:
            if domain is not None:
                rows = conn.execute(
                    "SELECT * FROM recon_runs WHERE domain = ? ORDER BY id DESC",
                    (domain,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM recon_runs ORDER BY id DESC"
                ).fetchall()

            runs: list[dict[str, Any]] = []
            for row in rows:
                item = dict(row)
                item["providers"] = _load_json_list(item.get("providers"))
                item["errors"] = {
                    str(err["stage"]): str(err["message"])
                    for err in conn.execute(
                        """
                        SELECT stage, message FROM recon_run_errors
                        WHERE run_id = ? ORDER BY stage
                        """,
                        (item["id"],),
                    )
                }
                runs.append(item)
            return runs
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Frontend-ready queries
    # ------------------------------------------------------------------

    def _view_rows(
        self,
        view: str,
        run_id: int | None,
        json_list_fields: Iterable[str] = (),
        order_by: str = "domain, host",
    ) -> list[dict[str, Any]]:
        sql = f"SELECT * FROM {view}"
        params: tuple[Any, ...] = ()
        if run_id is not None:
            sql += " WHERE run_id = ?"
            params = (int(run_id),)
        sql += f" ORDER BY {order_by}"

        parse_fields = tuple(json_list_fields)
        conn = self.connect()
        try:
            rows: list[dict[str, Any]] = []
            for row in conn.execute(sql, params):
                item = dict(row)
                for field_name in parse_fields:
                    if field_name in item:
                        item[field_name] = _load_json_list(item[field_name])
                rows.append(item)
            return rows
        finally:
            conn.close()

    def frontend_assets(self, run_id: int | None = None) -> list[dict[str, Any]]:
        """Stored assets with resolved IPs and HTTP/HTTPS services (view rows)."""

        return self._view_rows(
            "v_recon_frontend_assets", run_id, json_list_fields=("sources",)
        )

    def frontend_services(self, run_id: int | None = None) -> list[dict[str, Any]]:
        """HTTP/HTTPS services of frontend-eligible assets (view rows)."""

        return self._view_rows(
            "v_recon_frontend_services",
            run_id,
            json_list_fields=("tech",),
            order_by="domain, host, scheme, COALESCE(port, 0), url",
        )

    def frontend_ips(self, run_id: int | None = None) -> list[dict[str, Any]]:
        """Resolved IPs of frontend-eligible assets (view rows)."""

        return self._view_rows(
            "v_recon_frontend_ips", run_id, order_by="domain, host, record_type, ip"
        )
