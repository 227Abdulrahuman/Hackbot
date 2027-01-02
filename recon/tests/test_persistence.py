from __future__ import annotations

import io
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from recon.models import Asset, DNSRecord, HTTPService, Inventory
from recon.persistence import SCHEMA_PATH, ReconStore, default_db_path
from recon.pipeline import ReconPipeline, main, run_recon
from recon.providers import DiscoveryProvider

GENERATED_AT = "2026-01-02T03:04:05Z"

# Detailed records are stored for every host whose DNS resolved to >=1 IP.
STORED_HOSTS = {
    "api.example.com",
    "cdn.example.com",
    "ftp.example.com",
    "web.example.com",
    "www.example.com",
}
# Unresolved hosts are never stored in detail (aggregate stats only).
EXCLUDED_HOSTS = {
    "dead.example.com",
    "ghost.example.com",
}


def sample_inventory() -> Inventory:
    """Inventory with both reportable and excluded assets.

    Reportable (stored in detail: DNS resolved to >=1 IP):
      api.example.com  A+AAAA, http+https services
      cdn.example.com  A, https service
      ftp.example.com  A, only non-HTTP (ftp) service -> stored, no service row
      web.example.com  A, https service
      www.example.com  A, no services (DNS-only) -> stored with no services
    Excluded (aggregate stats only):
      dead.example.com  unresolved, no services
      ghost.example.com unresolved, https service
    """

    return Inventory(
        domain="example.com",
        generated_at=GENERATED_AT,
        providers=["subfinder"],
        errors={"provider:other": "not installed", "dns": "partial timeout"},
        assets=[
            Asset(
                host="api.example.com",
                sources=["other", "subfinder"],
                dns=DNSRecord(
                    host="api.example.com",
                    a=["1.2.3.4", "5.6.7.8"],
                    aaaa=["2001:db8::1"],
                    cname=["edge.example.net"],
                    status_code="NOERROR",
                    ttl=300,
                ),
                services=[
                    HTTPService(
                        host="api.example.com",
                        url="http://api.example.com",
                        scheme="http",
                        port=80,
                        status_code=301,
                        title="Moved",
                        content_length=42,
                        content_type="text/html",
                        webserver="nginx",
                        tech=["Nginx"],
                        ip="1.2.3.4",
                        cdn_name="cloudflare",
                        cdn_type="waf",
                        location="https://api.example.com/",
                    ),
                    HTTPService(
                        host="api.example.com",
                        url="https://api.example.com",
                        scheme="https",
                        port=443,
                        status_code=200,
                        title="API",
                        content_length=1000,
                        content_type="application/json",
                        webserver="nginx",
                        tech=["Nginx", "FastAPI"],
                        ip="1.2.3.4",
                    ),
                ],
            ),
            Asset(
                host="cdn.example.com",
                sources=["subfinder"],
                dns=DNSRecord(host="cdn.example.com", a=["9.9.9.9"]),
                services=[
                    HTTPService(
                        host="cdn.example.com",
                        url="https://cdn.example.com",
                        scheme="https",
                        port=443,
                        status_code=200,
                    )
                ],
            ),
            Asset(
                host="dead.example.com",
                sources=["other"],
                dns=DNSRecord(host="dead.example.com"),
            ),
            Asset(
                host="ftp.example.com",
                sources=["subfinder"],
                dns=DNSRecord(host="ftp.example.com", a=["6.6.6.6"]),
                services=[
                    HTTPService(
                        host="ftp.example.com",
                        url="ftp://ftp.example.com",
                        scheme="ftp",
                        port=21,
                        status_code=220,
                    )
                ],
            ),
            Asset(
                host="ghost.example.com",
                sources=["subfinder"],
                dns=DNSRecord(host="ghost.example.com"),
                services=[
                    HTTPService(
                        host="ghost.example.com",
                        url="https://ghost.example.com",
                        scheme="https",
                        port=443,
                        status_code=200,
                    )
                ],
            ),
            Asset(
                host="web.example.com",
                sources=["subfinder"],
                dns=DNSRecord(host="web.example.com", a=["7.7.7.7"]),
                services=[
                    HTTPService(
                        host="web.example.com",
                        url="https://web.example.com",
                        scheme="https",
                        port=443,
                        status_code=200,
                    )
                ],
            ),
            Asset(
                host="www.example.com",
                sources=["subfinder"],
                dns=DNSRecord(host="www.example.com", a=["8.8.4.4"]),
            ),
        ],
    )


def expected_stored_inventory(full: Inventory) -> Inventory:
    # Only HTTP/HTTPS services are persisted (schema constraint).
    assets = [
        Asset(
            host=asset.host,
            sources=list(asset.sources),
            dns=asset.dns,
            services=[
                service
                for service in asset.services
                if service.scheme in ("http", "https")
            ],
        )
        for asset in full.assets
        if asset.host in STORED_HOSTS
    ]
    return Inventory(
        domain=full.domain,
        generated_at=full.generated_at,
        providers=list(full.providers),
        errors=dict(full.errors),
        assets=assets,
    )


class SchemaMigrationTests(unittest.TestCase):
    def test_schema_extends_legacy_database_without_modifying_existing_tables(self) -> None:
        full_schema = SCHEMA_PATH.read_text(encoding="utf-8")
        marker = "-- Recon discovery run reporting"
        self.assertIn(marker, full_schema)
        legacy_schema = full_schema.split(marker, 1)[0]

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.executescript(legacy_schema)
            conn.execute(
                "INSERT INTO webapps (base_url, notes) VALUES (?, ?)",
                ("https://legacy.example.com", "keep me"),
            )
            conn.execute(
                """
                INSERT INTO credentials (webapp_id, account_name, auth_request)
                VALUES (1, 'alice', 'GET / HTTP/1.1')
                """
            )
            conn.commit()
            legacy_columns = [
                row[1] for row in conn.execute("PRAGMA table_info(webapps)")
            ]
            legacy_rows = conn.execute("SELECT * FROM webapps").fetchall()
            conn.close()

            store = ReconStore(db_path)
            store.initialize()  # idempotent re-apply

            conn = sqlite3.connect(db_path)
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
            views = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'view'"
                )
            }
            for expected in [
                "recon_runs",
                "recon_run_errors",
                "recon_assets",
                "recon_asset_ips",
                "recon_http_services",
            ]:
                self.assertIn(expected, tables)
            for expected in [
                "v_recon_frontend_assets",
                "v_recon_frontend_services",
                "v_recon_frontend_ips",
            ]:
                self.assertIn(expected, views)

            # recon_assets has no review columns.
            asset_columns = {
                row[1]
                for row in conn.execute("PRAGMA table_info(recon_assets)")
            }
            self.assertNotIn("reviewed", asset_columns)
            self.assertNotIn("reviewed_at", asset_columns)
            self.assertNotIn("review_notes", asset_columns)

            # Existing table structure and data are unchanged.
            self.assertEqual(
                [row[1] for row in conn.execute("PRAGMA table_info(webapps)")],
                legacy_columns,
            )
            self.assertEqual(
                conn.execute("SELECT * FROM webapps").fetchall(), legacy_rows
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM credentials").fetchone()[0], 1
            )
            conn.close()

    def test_initialize_upgrades_old_views_without_losing_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "upgrade.db"
            store = ReconStore(db_path)
            run_id = store.save_inventory(sample_inventory())

            # Simulate a database created under the old rule where the
            # frontend view hid assets without HTTP/HTTPS services.
            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                DROP VIEW v_recon_frontend_assets;
                CREATE VIEW v_recon_frontend_assets AS
                SELECT r.id AS run_id, r.domain AS domain,
                       r.generated_at AS generated_at, a.id AS asset_id,
                       a.host AS host, a.sources AS sources
                FROM recon_assets AS a
                JOIN recon_runs AS r ON r.id = a.run_id
                WHERE EXISTS (
                    SELECT 1 FROM recon_http_services AS s
                    WHERE s.asset_id = a.id
                );
                """
            )
            conn.commit()
            old_hosts = {
                row[0]
                for row in conn.execute("SELECT host FROM v_recon_frontend_assets")
            }
            counts_before = {
                table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in [
                    "recon_runs",
                    "recon_assets",
                    "recon_asset_ips",
                    "recon_http_services",
                ]
            }
            conn.close()
            self.assertNotIn("www.example.com", old_hosts)

            store.initialize()

            conn = sqlite3.connect(db_path)
            new_hosts = {
                row[0]
                for row in conn.execute("SELECT host FROM v_recon_frontend_assets")
            }
            counts_after = {
                table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in [
                    "recon_runs",
                    "recon_assets",
                    "recon_asset_ips",
                    "recon_http_services",
                ]
            }
            conn.close()
            self.assertEqual(new_hosts, STORED_HOSTS)
            self.assertEqual(counts_after, counts_before)
            self.assertEqual(store.get_run(run_id)["subdomains"], 7)

    def test_default_db_path_respects_env(self) -> None:
        with mock.patch.dict(os.environ, {"HACKBOT_DB": "/tmp/custom-hackbot.db"}):
            self.assertEqual(default_db_path(), Path("/tmp/custom-hackbot.db"))
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HACKBOT_DB", None)
            self.assertEqual(default_db_path().name, "hackbot.db")


class PersistenceRoundTripTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "recon.db"
        self.store = ReconStore(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolved_assets_stored_in_detail_including_dns_only(self) -> None:
        inventory = sample_inventory()
        run_id = self.store.save_inventory(inventory)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        run = conn.execute("SELECT * FROM recon_runs WHERE id = ?", (run_id,)).fetchone()
        self.assertEqual(run["domain"], "example.com")
        self.assertEqual(run["generated_at"], GENERATED_AT)
        self.assertEqual(json.loads(run["providers"]), ["subfinder"])

        # Aggregate statistics cover the WHOLE run, including excluded assets.
        summary = inventory.summary()
        self.assertEqual(summary["subdomains"], 7)
        for key in [
            "subdomains",
            "resolved",
            "unresolved",
            "web_hosts",
            "http_hosts",
            "https_hosts",
            "http_services",
            "https_services",
            "services",
        ]:
            self.assertEqual(run[key], summary[key], msg=key)

        # Errors are preserved regardless of asset exclusion.
        error_rows = conn.execute(
            "SELECT stage, message FROM recon_run_errors WHERE run_id = ? ORDER BY stage",
            (run_id,),
        ).fetchall()
        self.assertEqual(
            {row["stage"]: row["message"] for row in error_rows},
            inventory.errors,
        )

        # Detailed records exist for EVERY resolved host (DNS-only included).
        stored_hosts = {
            row["host"]
            for row in conn.execute("SELECT host FROM recon_assets")
        }
        self.assertEqual(stored_hosts, STORED_HOSTS)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM recon_assets").fetchone()[0], 5
        )
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM recon_asset_ips").fetchone()[0], 7
        )
        # Only HTTP/HTTPS services are persisted (ftp service is dropped).
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM recon_http_services").fetchone()[0], 4
        )
        ftp = conn.execute(
            "SELECT id, resolved FROM recon_assets WHERE host = 'ftp.example.com'"
        ).fetchone()
        self.assertEqual(ftp["resolved"], 1)
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM recon_http_services WHERE asset_id = ?",
                (ftp["id"],),
            ).fetchone()[0],
            0,
        )
        www = conn.execute(
            "SELECT id, resolved FROM recon_assets WHERE host = 'www.example.com'"
        ).fetchone()
        self.assertEqual(www["resolved"], 1)
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM recon_http_services WHERE asset_id = ?",
                (www["id"],),
            ).fetchone()[0],
            0,
        )
        for host in EXCLUDED_HOSTS:
            self.assertNotIn(host, stored_hosts)

        api = conn.execute(
            "SELECT * FROM recon_assets WHERE host = 'api.example.com'"
        ).fetchone()
        self.assertNotIn("reviewed", api.keys())
        self.assertEqual(json.loads(api["sources"]), ["other", "subfinder"])
        self.assertEqual(api["resolved"], 1)
        self.assertEqual(api["dns_status_code"], "NOERROR")
        self.assertEqual(api["dns_ttl"], 300)
        self.assertEqual(json.loads(api["cnames"]), ["edge.example.net"])
        api_ips = conn.execute(
            "SELECT ip, record_type FROM recon_asset_ips WHERE asset_id = ? ORDER BY id",
            (api["id"],),
        ).fetchall()
        self.assertEqual(
            [(r["ip"], r["record_type"]) for r in api_ips],
            [
                ("1.2.3.4", "A"),
                ("5.6.7.8", "A"),
                ("2001:db8::1", "AAAA"),
            ],
        )
        conn.close()

    def test_load_inventory_returns_only_stored_details_and_preserves_metadata(self) -> None:
        inventory = sample_inventory()
        run_id = self.store.save_inventory(inventory)

        loaded = self.store.load_inventory(run_id)
        expected = expected_stored_inventory(inventory)
        self.assertEqual(loaded.to_dict(), expected.to_dict())
        self.assertEqual(
            [asset.host for asset in loaded.assets],
            [
                "api.example.com",
                "cdn.example.com",
                "ftp.example.com",
                "web.example.com",
                "www.example.com",
            ],
        )
        # Run-level stats remain the full-run aggregates for unresolved hosts.
        run = self.store.get_run(run_id)
        self.assertEqual(run["subdomains"], 7)
        self.assertEqual(run["errors"], inventory.errors)
        self.assertEqual(run["providers"], ["subfinder"])
        self.assertEqual(loaded.summary()["subdomains"], 5)

    def test_run_with_only_unresolved_hosts_keeps_stats_and_errors_only(self) -> None:
        inventory = sample_inventory()
        inventory.assets = [
            asset for asset in inventory.assets if asset.host in EXCLUDED_HOSTS
        ]
        run_id = self.store.save_inventory(inventory)

        conn = sqlite3.connect(self.db_path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM recon_assets").fetchone()[0], 0)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM recon_asset_ips").fetchone()[0], 0)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM recon_http_services").fetchone()[0], 0
        )
        conn.close()

        run = self.store.get_run(run_id)
        self.assertEqual(run["subdomains"], 2)
        self.assertEqual(run["resolved"], 0)
        self.assertEqual(run["unresolved"], 2)
        self.assertEqual(run["errors"], inventory.errors)
        self.assertEqual(run["services"], 1)

        loaded = self.store.load_inventory(run_id)
        self.assertEqual(loaded.assets, [])
        self.assertEqual(loaded.errors, inventory.errors)

    def test_load_and_get_missing_run_raises(self) -> None:
        with self.assertRaises(ValueError):
            self.store.load_inventory(999)
        with self.assertRaises(ValueError):
            self.store.get_run(999)

    def test_list_runs(self) -> None:
        first_id = self.store.save_inventory(sample_inventory())
        second = sample_inventory()
        second.domain = "other.example.com"
        second.errors = {}
        second_id = self.store.save_inventory(second)

        runs = self.store.list_runs()
        self.assertEqual([run["id"] for run in runs], [second_id, first_id])
        self.assertEqual(runs[0]["errors"], {})
        self.assertEqual(runs[1]["providers"], ["subfinder"])
        self.assertEqual(runs[1]["errors"], sample_inventory().errors)
        self.assertEqual(runs[1]["subdomains"], 7)
        self.assertEqual(runs[1]["services"], sample_inventory().summary()["services"])

        filtered = self.store.list_runs(domain="example.com")
        self.assertEqual([run["id"] for run in filtered], [first_id])

    def test_foreign_key_cascades(self) -> None:
        run_id = self.store.save_inventory(sample_inventory())
        conn = self.store.connect()
        with conn:
            conn.execute("DELETE FROM recon_runs WHERE id = ?", (run_id,))
        for table in [
            "recon_run_errors",
            "recon_assets",
            "recon_asset_ips",
            "recon_http_services",
        ]:
            count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            self.assertEqual(count, 0, msg=table)
        conn.close()

    def test_non_http_service_is_not_persisted_for_stored_asset(self) -> None:
        inventory = sample_inventory()
        api = inventory.get_asset("api.example.com")
        api.services.append(
            HTTPService(
                host="api.example.com",
                url="ftp://api.example.com",
                scheme="ftp",
                port=21,
                status_code=220,
            )
        )
        run_id = self.store.save_inventory(inventory)

        conn = sqlite3.connect(self.db_path)
        api_id = conn.execute(
            "SELECT id FROM recon_assets WHERE run_id = ? AND host = 'api.example.com'",
            (run_id,),
        ).fetchone()[0]
        stored_urls = [
            row[0]
            for row in conn.execute(
                "SELECT url FROM recon_http_services WHERE asset_id = ? ORDER BY url",
                (api_id,),
            )
        ]
        self.assertEqual(
            stored_urls,
            ["http://api.example.com", "https://api.example.com"],
        )
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM recon_http_services WHERE scheme NOT IN ('http','https')"
            ).fetchone()[0],
            0,
        )
        conn.close()


class FrontendViewTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "recon.db"
        self.store = ReconStore(self.db_path)
        self.run_id = self.store.save_inventory(sample_inventory())

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_excluded_assets_have_no_detailed_rows_and_never_appear(self) -> None:
        conn = sqlite3.connect(self.db_path)
        hosts = {row[0] for row in conn.execute("SELECT host FROM recon_assets")}
        conn.close()
        self.assertEqual(hosts, STORED_HOSTS)
        self.assertTrue(hosts.isdisjoint(EXCLUDED_HOSTS))

        view_hosts = {row["host"] for row in self.store.frontend_assets()}
        service_hosts = {row["host"] for row in self.store.frontend_services()}
        ip_hosts = {row["host"] for row in self.store.frontend_ips()}
        self.assertEqual(view_hosts, STORED_HOSTS)
        # Only web-serving hosts appear in the services view.
        self.assertEqual(
            service_hosts,
            {"api.example.com", "cdn.example.com", "web.example.com"},
        )
        self.assertEqual(ip_hosts, STORED_HOSTS)

    def test_frontend_views_expose_stored_assets_including_dns_only(self) -> None:
        assets = self.store.frontend_assets()
        self.assertEqual(
            [row["host"] for row in assets],
            [
                "api.example.com",
                "cdn.example.com",
                "ftp.example.com",
                "web.example.com",
                "www.example.com",
            ],
        )

        api, cdn, ftp, web, www = assets
        self.assertEqual(api["run_id"], self.run_id)
        self.assertEqual(api["domain"], "example.com")
        self.assertEqual(api["sources"], ["other", "subfinder"])
        self.assertNotIn("reviewed_at", api)
        self.assertNotIn("review_notes", api)
        self.assertEqual(api["ip_count"], 3)
        self.assertEqual(api["ip_addresses"], "1.2.3.4, 5.6.7.8, 2001:db8::1")
        self.assertEqual(api["http_services"], 1)
        self.assertEqual(api["https_services"], 1)
        self.assertEqual(api["services"], 2)

        self.assertEqual(cdn["ip_count"], 1)
        self.assertEqual(cdn["ip_addresses"], "9.9.9.9")
        self.assertEqual(cdn["http_services"], 0)
        self.assertEqual(cdn["https_services"], 1)
        self.assertEqual(cdn["services"], 1)

        self.assertEqual(web["ip_addresses"], "7.7.7.7")
        self.assertEqual(web["https_services"], 1)

        # DNS-only / non-HTTP assets are visible with their IPs and 0 services.
        self.assertEqual(ftp["ip_count"], 1)
        self.assertEqual(ftp["ip_addresses"], "6.6.6.6")
        self.assertEqual(ftp["http_services"], 0)
        self.assertEqual(ftp["https_services"], 0)
        self.assertEqual(ftp["services"], 0)
        self.assertEqual(www["ip_count"], 1)
        self.assertEqual(www["ip_addresses"], "8.8.4.4")
        self.assertEqual(www["services"], 0)

        services = self.store.frontend_services()
        self.assertEqual(
            [s["url"] for s in services],
            [
                "http://api.example.com",
                "https://api.example.com",
                "https://cdn.example.com",
                "https://web.example.com",
            ],
        )
        api_https = services[1]
        self.assertEqual(api_https["tech"], ["Nginx", "FastAPI"])
        self.assertEqual(api_https["status_code"], 200)
        self.assertEqual(services[0]["location"], "https://api.example.com/")

        ips = self.store.frontend_ips()
        self.assertEqual(
            [(i["host"], i["ip"], i["record_type"]) for i in ips],
            [
                ("api.example.com", "1.2.3.4", "A"),
                ("api.example.com", "5.6.7.8", "A"),
                ("api.example.com", "2001:db8::1", "AAAA"),
                ("cdn.example.com", "9.9.9.9", "A"),
                ("ftp.example.com", "6.6.6.6", "A"),
                ("web.example.com", "7.7.7.7", "A"),
                ("www.example.com", "8.8.4.4", "A"),
            ],
        )

        # Run filter is respected.
        self.assertEqual(len(self.store.frontend_assets(self.run_id)), 5)
        self.assertEqual(self.store.frontend_assets(self.run_id + 999), [])
        self.assertEqual(self.store.frontend_services(self.run_id + 999), [])
        self.assertEqual(self.store.frontend_ips(self.run_id + 999), [])

    def test_review_workflow_removed_from_store(self) -> None:
        self.assertFalse(hasattr(self.store, "mark_reviewed"))
        self.assertFalse(hasattr(self.store, "mark_host_reviewed"))


class _StaticProvider(DiscoveryProvider):
    name = "static"

    def discover(self, domain: str) -> set[str]:
        return {"api.example.com", "dead.example.com"}


class _FakeResolver:
    def resolve(self, hosts):
        hosts = list(hosts)
        return {
            host: DNSRecord(
                host=host,
                a=["1.2.3.4"] if host == "api.example.com" else [],
            )
            for host in hosts
        }


class _FakeChecker:
    def check(self, hosts):
        return {
            host: [
                HTTPService(
                    host=host,
                    url=f"https://{host}",
                    scheme="https",
                    port=443,
                    status_code=200,
                )
            ]
            for host in hosts
            if host == "api.example.com"
        }


class PipelinePersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "pipeline.db"
        self.store = ReconStore(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _pipeline(self, store=None) -> ReconPipeline:
        return ReconPipeline(
            providers=[_StaticProvider()],
            resolver=_FakeResolver(),
            checker=_FakeChecker(),
            store=store,
        )

    def test_pipeline_persists_eligible_detail_by_default(self) -> None:
        pipeline = self._pipeline(store=self.store)
        pipeline.run("example.com")

        self.assertEqual(pipeline.last_run_id, 1)
        run = self.store.get_run(1)
        self.assertEqual(run["subdomains"], 2)
        self.assertEqual(run["resolved"], 1)
        self.assertEqual(run["https_services"], 1)
        self.assertEqual(run["errors"], {})

        loaded = self.store.load_inventory(1)
        # api resolved -> stored; dead unresolved -> excluded.
        self.assertEqual([a.host for a in loaded.assets], ["api.example.com"])
        api = loaded.assets[0]
        self.assertEqual(api.ips, ["1.2.3.4"])
        self.assertEqual([s.url for s in api.services], ["https://api.example.com"])

    def test_pipeline_run_level_store_overrides_and_no_store(self) -> None:
        pipeline = self._pipeline()
        inventory = pipeline.run("example.com")
        self.assertIsNone(pipeline.last_run_id)
        self.assertEqual(self.store.list_runs(), [])
        self.assertEqual(inventory.domain, "example.com")

        pipeline.run("example.com", store=self.store)
        self.assertEqual(pipeline.last_run_id, 1)
        self.assertEqual(len(self.store.list_runs()), 1)
        self.assertEqual(
            [a.host for a in self.store.load_inventory(1).assets],
            ["api.example.com"],
        )

    def test_run_recon_with_store(self) -> None:
        inventory = run_recon(
            "example.com",
            providers=[_StaticProvider()],
            resolver=_FakeResolver(),
            checker=_FakeChecker(),
            store=self.store,
        )
        runs = self.store.list_runs()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["domain"], "example.com")
        self.assertEqual(runs[0]["subdomains"], 2)

        loaded = self.store.load_inventory(runs[0]["id"])
        self.assertEqual(
            loaded.to_dict()["assets"],
            [inventory.get_asset("api.example.com").to_dict()],
        )

    def test_failed_checker_still_stores_resolved_dns_only_assets(self) -> None:
        class FailingChecker:
            def check(self, hosts):
                raise RuntimeError("httpx unavailable")

        pipeline = ReconPipeline(
            providers=[_StaticProvider()],
            resolver=_FakeResolver(),
            checker=FailingChecker(),
            store=self.store,
        )
        pipeline.run("example.com")
        run = self.store.get_run(pipeline.last_run_id)
        self.assertEqual(run["errors"], {"http": "httpx unavailable"})
        self.assertEqual(run["subdomains"], 2)
        self.assertEqual(run["resolved"], 1)
        self.assertEqual(run["services"], 0)

        # Resolved host without web services is a DNS-only asset -> stored;
        # unresolved host remains aggregate-only.
        loaded = self.store.load_inventory(pipeline.last_run_id)
        self.assertEqual(loaded.errors, {"http": "httpx unavailable"})
        self.assertEqual([a.host for a in loaded.assets], ["api.example.com"])
        self.assertEqual(loaded.assets[0].services, [])

    def test_pipeline_stores_resolved_dns_only_and_skips_unresolved(self) -> None:
        class Provider(DiscoveryProvider):
            name = "static"

            def discover(self, domain: str) -> set[str]:
                return {"api.example.com", "dns.example.com", "dead.example.com"}

        class Resolver:
            def resolve(self, hosts):
                return {
                    "api.example.com": DNSRecord(host="api.example.com", a=["1.2.3.4"]),
                    "dns.example.com": DNSRecord(host="dns.example.com", a=["5.6.7.8"]),
                    "dead.example.com": DNSRecord(host="dead.example.com"),
                }

        class Checker:
            def check(self, hosts):
                return {
                    "api.example.com": [
                        HTTPService(
                            host="api.example.com",
                            url="https://api.example.com",
                            scheme="https",
                            port=443,
                            status_code=200,
                        )
                    ]
                }

        pipeline = ReconPipeline(
            providers=[Provider()],
            resolver=Resolver(),
            checker=Checker(),
            store=self.store,
        )
        pipeline.run("example.com")
        run = self.store.get_run(pipeline.last_run_id)
        self.assertEqual(run["subdomains"], 3)
        self.assertEqual(run["resolved"], 2)
        self.assertEqual(run["unresolved"], 1)
        self.assertEqual(run["web_hosts"], 1)
        self.assertEqual(run["services"], 1)

        loaded = self.store.load_inventory(pipeline.last_run_id)
        self.assertEqual(
            [a.host for a in loaded.assets],
            ["api.example.com", "dns.example.com"],
        )
        dns_only = loaded.get_asset("dns.example.com")
        self.assertEqual(dns_only.ips, ["5.6.7.8"])
        self.assertEqual(dns_only.services, [])


class CliPersistenceTests(unittest.TestCase):
    def _run_cli(self, argv: list[str], inventory: Inventory | None = None):
        inventory = inventory if inventory is not None else sample_inventory()

        class StubPipeline:
            def __init__(self, providers=None):
                self.providers = providers

            def run(self, domain):
                return inventory

        out = io.StringIO()
        err = io.StringIO()
        with mock.patch("recon.pipeline.ReconPipeline", StubPipeline):
            with redirect_stdout(out), redirect_stderr(err):
                code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_persists_resolved_assets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            code, stdout, stderr = self._run_cli(
                ["example.com", "--db", str(db_path)]
            )
            self.assertEqual(code, 0)
            self.assertIn("Domain: example.com", stdout)
            self.assertIn("Stored recon run #1", stderr)
            self.assertTrue(db_path.exists())
            # No JSON file was written (permanent JSON output is optional).
            self.assertEqual(list(Path(tmp).glob("*.json")), [])

            store = ReconStore(db_path, initialize=False)
            runs = store.list_runs()
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["subdomains"], 7)
            self.assertEqual(runs[0]["errors"], sample_inventory().errors)
            stored = store.load_inventory(runs[0]["id"])
            self.assertEqual(
                [a.host for a in stored.assets],
                [
                    "api.example.com",
                    "cdn.example.com",
                    "ftp.example.com",
                    "web.example.com",
                    "www.example.com",
                ],
            )

    def test_cli_json_stdout_stays_pure_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            code, stdout, stderr = self._run_cli(
                ["example.com", "--db", str(db_path), "--json"]
            )
            self.assertEqual(code, 0)
            parsed = json.loads(stdout)
            self.assertEqual(parsed["domain"], "example.com")
            self.assertEqual(parsed["summary"]["subdomains"], 7)
            self.assertIn("Stored recon run #1", stderr)
            self.assertTrue(db_path.exists())

    def test_cli_no_db_skips_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            code, stdout, stderr = self._run_cli(
                ["example.com", "--db", str(db_path), "--no-db"]
            )
            self.assertEqual(code, 0)
            self.assertFalse(db_path.exists())
            self.assertNotIn("Stored recon run", stderr)
            self.assertIn("Domain: example.com", stdout)

    def test_cli_default_db_from_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "env.db"
            with mock.patch.dict(os.environ, {"HACKBOT_DB": str(db_path)}):
                code, _stdout, stderr = self._run_cli(["example.com"])
            self.assertEqual(code, 0)
            self.assertIn("Stored recon run #1", stderr)
            self.assertTrue(db_path.exists())
            self.assertEqual(len(ReconStore(db_path, initialize=False).list_runs()), 1)

    def test_cli_optional_output_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cli.db"
            json_path = Path(tmp) / "inventory.json"
            code, _stdout, _stderr = self._run_cli(
                [
                    "example.com",
                    "--db",
                    str(db_path),
                    "--output",
                    str(json_path),
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(json_path.exists())
            self.assertEqual(
                json.loads(json_path.read_text(encoding="utf-8"))["domain"],
                "example.com",
            )


if __name__ == "__main__":
    unittest.main()
