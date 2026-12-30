from __future__ import annotations

import unittest
from unittest import mock

from recon.http_checker import HTTPChecker, HTTPCheckerError, _ProcessResult


SAMPLE_HTTP = (
    '{"timestamp":"t","cdn_name":"cloudflare","cdn_type":"waf","port":"80",'
    '"url":"http://example.com","input":"example.com","location":"https://example.com/",'
    '"title":"Example","scheme":"http","webserver":"cloudflare",'
    '"content_type":"text/html","host":"example.com","host_ip":"104.20.23.154",'
    '"tech":["Cloudflare","HTTP/3"],"content_length":577,"status_code":200,"failed":false}'
)

SAMPLE_HTTPS = (
    '{"timestamp":"t","cdn_name":"cloudflare","cdn_type":"waf","port":"443",'
    '"url":"https://example.com","input":"example.com","title":"Example",'
    '"scheme":"https","webserver":"cloudflare","content_type":"text/html",'
    '"host":"example.com","host_ip":"104.20.23.154","tech":["Cloudflare"],'
    '"content_length":577,"status_code":200,"failed":false}'
)

FAILED = (
    '{"timestamp":"t","url":"https://dead.example.com","input":"dead.example.com",'
    '"status_code":0,"failed":true,"error":"no address found"}'
)


class HTTPCheckerTests(unittest.TestCase):
    def test_build_command(self) -> None:
        checker = HTTPChecker(
            threads=10,
            rate_limit=50,
            retries=1,
            request_timeout=5,
            extra_args=["-random-agent"],
        )
        cmd = checker.build_command()
        self.assertEqual(cmd[0], "httpx-toolkit")
        for flag in ["-silent", "-json", "-sc", "-title", "-cl", "-ct", "-td",
                     "-web-server", "-ip", "-cdn", "-nf"]:
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("-t") + 1], "10")
        self.assertEqual(cmd[cmd.index("-rl") + 1], "50")
        self.assertEqual(cmd[cmd.index("-retries") + 1], "1")
        self.assertEqual(cmd[cmd.index("-timeout") + 1], "5")
        self.assertEqual(cmd[-1], "-random-agent")

    def test_probes_both_schemes_and_skips_failed(self) -> None:
        stdout = "\n".join([SAMPLE_HTTP, SAMPLE_HTTPS, FAILED, "noise", ""])
        checker = HTTPChecker()
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(0, stdout, ""),
        ) as run:
            services = checker.check(["Example.com.", "dead.example.com", "example.com"])

        self.assertEqual(
            run.call_args.args[1], ["example.com", "dead.example.com"]
        )
        self.assertEqual(set(services), {"example.com"})
        self.assertEqual(len(services["example.com"]), 2)

        http, https = services["example.com"]
        self.assertEqual(http.scheme, "http")
        self.assertEqual(http.port, 80)
        self.assertEqual(http.status_code, 200)
        self.assertEqual(http.url, "http://example.com")
        self.assertEqual(http.title, "Example")
        self.assertEqual(http.content_length, 577)
        self.assertEqual(http.content_type, "text/html")
        self.assertEqual(http.webserver, "cloudflare")
        self.assertEqual(http.tech, ["Cloudflare", "HTTP/3"])
        self.assertEqual(http.ip, "104.20.23.154")
        self.assertEqual(http.cdn_name, "cloudflare")
        self.assertEqual(http.cdn_type, "waf")
        self.assertEqual(http.location, "https://example.com/")

        self.assertEqual(https.scheme, "https")
        self.assertEqual(https.port, 443)
        self.assertIsNone(https.location)

    def test_dedupes_identical_urls(self) -> None:
        stdout = "\n".join([SAMPLE_HTTPS, SAMPLE_HTTPS])
        checker = HTTPChecker()
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(0, stdout, ""),
        ):
            services = checker.check(["example.com"])
        self.assertEqual(len(services["example.com"]), 1)

    def test_ignores_services_for_unrequested_hosts(self) -> None:
        checker = HTTPChecker()
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(0, SAMPLE_HTTPS + "\n", ""),
        ):
            self.assertEqual(checker.check(["other.example.com"]), {})

    def test_falls_back_to_input_and_url_host(self) -> None:
        line = (
            '{"url":"https://api.example.com/","input":"api.example.com",'
            '"status_code":204,"failed":false,"tech":"nginx"}'
        )
        checker = HTTPChecker()
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(0, line, ""),
        ):
            services = checker.check(["api.example.com"])
        service = services["api.example.com"][0]
        self.assertEqual(service.host, "api.example.com")
        self.assertEqual(service.scheme, "https")
        self.assertEqual(service.status_code, 204)
        self.assertEqual(service.tech, ["nginx"])

    def test_only_failed_entries_returns_empty(self) -> None:
        checker = HTTPChecker()
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(0, FAILED + "\n", ""),
        ):
            self.assertEqual(checker.check(["dead.example.com"]), {})

    def test_empty_input_skips_command(self) -> None:
        checker = HTTPChecker()
        with mock.patch.object(checker, "_run_command") as run:
            self.assertEqual(checker.check([]), {})
            self.assertEqual(checker.check(["bad host"]), {})
            run.assert_not_called()

    def test_missing_binary_raises(self) -> None:
        checker = HTTPChecker(binary="missing-httpx")
        with mock.patch.object(checker, "_run_command", side_effect=FileNotFoundError):
            with self.assertRaises(HTTPCheckerError):
                checker.check(["example.com"])

    def test_nonzero_exit_without_output_raises(self) -> None:
        checker = HTTPChecker()
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(1, "", "bad flags"),
        ):
            with self.assertRaises(HTTPCheckerError) as ctx:
                checker.check(["example.com"])
        self.assertIn("bad flags", str(ctx.exception))

    def test_timeout_without_output_raises(self) -> None:
        checker = HTTPChecker(timeout=2)
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(-9, "", "", timed_out=True),
        ):
            with self.assertRaises(HTTPCheckerError) as ctx:
                checker.check(["example.com"])
        self.assertIn("timed out", str(ctx.exception))

    def test_timeout_with_partial_output_returns_partial(self) -> None:
        checker = HTTPChecker(timeout=2)
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(-9, SAMPLE_HTTPS + "\n", "", timed_out=True),
        ):
            services = checker.check(["example.com", "other.example.com"])
        self.assertIn("example.com", services)
        self.assertNotIn("other.example.com", services)

    def test_partial_output_with_only_failed_entries_is_not_error(self) -> None:
        checker = HTTPChecker(timeout=2)
        with mock.patch.object(
            checker,
            "_run_command",
            return_value=_ProcessResult(-9, FAILED + "\n", "", timed_out=True),
        ):
            self.assertEqual(checker.check(["dead.example.com"]), {})


if __name__ == "__main__":
    unittest.main()
