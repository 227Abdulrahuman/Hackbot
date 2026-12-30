from __future__ import annotations

import unittest
from unittest import mock

from recon.dns_resolver import DNSResolver, DNSResolverError, _ProcessResult
from recon.models import DNSRecord


class DNSResolverTests(unittest.TestCase):
    def test_build_command(self) -> None:
        resolver = DNSResolver(
            threads=25,
            rate_limit=10,
            resolvers=["1.1.1.1:53", "8.8.8.8:53"],
            extra_args=["-retry", "1"],
        )
        cmd = resolver.build_command()
        self.assertEqual(cmd[0], "dnsx")
        for flag in ["-silent", "-json", "-a", "-aaaa", "-cname", "-duc"]:
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("-t") + 1], "25")
        self.assertEqual(cmd[cmd.index("-rl") + 1], "10")
        self.assertEqual(cmd[cmd.index("-r") + 1], "1.1.1.1:53,8.8.8.8:53")
        self.assertEqual(cmd[-2:], ["-retry", "1"])

    def test_resolves_hosts_and_marks_unresolved(self) -> None:
        stdout = "\n".join(
            [
                '{"host":"example.com","ttl":300,"a":["1.2.3.4","5.6.7.8"],'
                '"aaaa":["2001:db8::1"],"status_code":"NOERROR"}',
                '{"host":"www.example.com","ttl":60,"a":["9.9.9.9"],'
                '"cname":["example.com"],"status_code":"NOERROR"}',
                "not json",
                "",
            ]
        )
        resolver = DNSResolver()
        with mock.patch.object(
            resolver,
            "_run_command",
            return_value=_ProcessResult(0, stdout, ""),
        ) as run:
            records = resolver.resolve(
                ["Example.com.", "www.example.com", "dead.example.com", "example.com"]
            )

        self.assertEqual(
            run.call_args.args[1],
            ["example.com", "www.example.com", "dead.example.com"],
        )
        self.assertEqual(set(records), {"example.com", "www.example.com", "dead.example.com"})

        apex = records["example.com"]
        self.assertTrue(apex.resolved)
        self.assertEqual(apex.a, ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(apex.aaaa, ["2001:db8::1"])
        self.assertEqual(apex.status_code, "NOERROR")
        self.assertEqual(apex.ttl, 300)

        www = records["www.example.com"]
        self.assertTrue(www.resolved)
        self.assertEqual(www.cname, ["example.com"])

        dead = records["dead.example.com"]
        self.assertFalse(dead.resolved)
        self.assertEqual(dead.ips, [])
        self.assertIsNone(dead.status_code)

    def test_cname_only_without_a_record_is_unresolved(self) -> None:
        stdout = '{"host":"alias.example.com","cname":["target.example.com"]}\n'
        resolver = DNSResolver()
        with mock.patch.object(
            resolver,
            "_run_command",
            return_value=_ProcessResult(0, stdout, ""),
        ):
            records = resolver.resolve(["alias.example.com"])
        self.assertFalse(records["alias.example.com"].resolved)
        self.assertEqual(records["alias.example.com"].cname, ["target.example.com"])

    def test_empty_input_skips_command(self) -> None:
        resolver = DNSResolver()
        with mock.patch.object(resolver, "_run_command") as run:
            self.assertEqual(resolver.resolve([]), {})
            self.assertEqual(resolver.resolve(["bad host", ""]), {})
            run.assert_not_called()

    def test_merges_duplicate_host_lines(self) -> None:
        stdout = "\n".join(
            [
                '{"host":"example.com","a":["1.1.1.1"]}',
                '{"host":"example.com","a":["1.1.1.1","2.2.2.2"],"aaaa":["::1"]}',
            ]
        )
        resolver = DNSResolver()
        with mock.patch.object(
            resolver,
            "_run_command",
            return_value=_ProcessResult(0, stdout, ""),
        ):
            records = resolver.resolve(["example.com"])
        self.assertEqual(records["example.com"].a, ["1.1.1.1", "2.2.2.2"])
        self.assertEqual(records["example.com"].aaaa, ["::1"])

    def test_missing_binary_raises(self) -> None:
        resolver = DNSResolver(binary="missing-dnsx")
        with mock.patch.object(resolver, "_run_command", side_effect=FileNotFoundError):
            with self.assertRaises(DNSResolverError):
                resolver.resolve(["example.com"])

    def test_nonzero_exit_without_output_raises(self) -> None:
        resolver = DNSResolver()
        with mock.patch.object(
            resolver,
            "_run_command",
            return_value=_ProcessResult(1, "", "resolver error"),
        ):
            with self.assertRaises(DNSResolverError) as ctx:
                resolver.resolve(["example.com"])
        self.assertIn("resolver error", str(ctx.exception))

    def test_timeout_without_output_raises(self) -> None:
        resolver = DNSResolver(timeout=2)
        with mock.patch.object(
            resolver,
            "_run_command",
            return_value=_ProcessResult(-9, "", "", timed_out=True),
        ):
            with self.assertRaises(DNSResolverError) as ctx:
                resolver.resolve(["example.com"])
        self.assertIn("timed out", str(ctx.exception))

    def test_timeout_with_partial_output_returns_partial(self) -> None:
        stdout = '{"host":"example.com","a":["1.2.3.4"]}\n'
        resolver = DNSResolver(timeout=2)
        with mock.patch.object(
            resolver,
            "_run_command",
            return_value=_ProcessResult(-9, stdout, "", timed_out=True),
        ):
            records = resolver.resolve(["example.com", "other.example.com"])
        self.assertTrue(records["example.com"].resolved)
        self.assertFalse(records["other.example.com"].resolved)

    def test_parse_output_can_be_called_directly(self) -> None:
        record = DNSResolver._parse_output('{"host":"a.com","a":["1.2.3.4"]}\n')["a.com"]
        self.assertIsInstance(record, DNSRecord)
        self.assertEqual(record.a, ["1.2.3.4"])


if __name__ == "__main__":
    unittest.main()
