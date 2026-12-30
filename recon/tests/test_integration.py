"""Live integration tests against the installed Kali tools.

Skipped by default.  Run with::

    HACKBOT_RECON_INTEGRATION=1 python -m unittest discover -s recon/tests -t .
"""

from __future__ import annotations

import os
import unittest

from recon.dns_resolver import DNSResolver
from recon.http_checker import HTTPChecker
from recon.models import Asset, Inventory
from recon.pipeline import ReconPipeline
from recon.providers import DiscoveryProvider

RUN_INTEGRATION = os.environ.get("HACKBOT_RECON_INTEGRATION") == "1"


@unittest.skipUnless(RUN_INTEGRATION, "set HACKBOT_RECON_INTEGRATION=1 to run")
class ToolIntegrationTests(unittest.TestCase):
    def test_dnsx_resolves_example_com(self) -> None:
        records = DNSResolver(timeout=30).resolve(["example.com", "nonexistent-abcxyz123.example.com"])
        self.assertTrue(records["example.com"].resolved)
        self.assertTrue(records["example.com"].a or records["example.com"].aaaa)
        self.assertFalse(records["nonexistent-abcxyz123.example.com"].resolved)

    def test_httpx_probes_example_com(self) -> None:
        services = HTTPChecker(timeout=60).check(["example.com"])
        self.assertIn("example.com", services)
        schemes = {service.scheme for service in services["example.com"]}
        self.assertIn("https", schemes)
        for service in services["example.com"]:
            self.assertIsNotNone(service.status_code)
            self.assertGreater(service.status_code or 0, 0)

    def test_pipeline_with_real_resolver_and_checker(self) -> None:
        class StaticProvider(DiscoveryProvider):
            name = "static"

            def discover(self, domain: str) -> set[str]:
                return {"example.com", "nonexistent-abcxyz123.example.com"}

        inventory = ReconPipeline(
            providers=[StaticProvider()],
            resolver=DNSResolver(timeout=30),
            checker=HTTPChecker(timeout=60),
        ).run("example.com")

        self.assertEqual(inventory.summary()["subdomains"], 2)
        self.assertEqual(inventory.summary()["resolved"], 1)
        self.assertGreaterEqual(inventory.summary()["https_services"], 1)
        self.assertEqual(inventory.errors, {})
        asset = inventory.get_asset("example.com")
        self.assertIsInstance(asset, Asset)
        self.assertTrue(asset.is_web)
        Inventory.from_json(inventory.to_json())


if __name__ == "__main__":
    unittest.main()
