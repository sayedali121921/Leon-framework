"""Regression coverage for restrictive configured and task scopes."""

import unittest

from framework.tools.scope import TargetScope, TargetScopeError


class TargetScopeBoundsTests(unittest.TestCase):
    def test_rejects_universal_unspecified_multicast_and_overbroad_ranges(self):
        for cidr in ("0.0.0.0/0", "::/0", "224.0.0.0/4", "10.0.0.0/8"):
            with self.subTest(cidr=cidr), self.assertRaises(ValueError):
                TargetScope(allowed_cidrs=[cidr])

        with self.assertRaises(ValueError):
            TargetScope(allowed_cidrs=["0.0.0.0/8"])
        with self.assertRaises(ValueError):
            TargetScope(allowed_cidrs=["ff00::/8"])

    def test_accepts_private_24_and_host_32(self):
        self.assertEqual(
            TargetScope(allowed_cidrs=["192.168.56.0/24"]).allowed_cidrs,
            ["192.168.56.0/24"],
        )
        self.assertEqual(
            TargetScope(allowed_cidrs=["10.2.3.4/32"]).allowed_cidrs,
            ["10.2.3.4/32"],
        )

    def test_explicit_setting_can_allow_broad_ipv4_range(self):
        scope = TargetScope(
            allowed_cidrs=["10.0.0.0/8"],
            allow_broad_ipv4_cidrs=True,
        )
        self.assertEqual(scope.allowed_cidrs, ["10.0.0.0/8"])

    def test_task_scope_cannot_grant_outside_configured_range(self):
        configured = TargetScope(allowed_cidrs=["192.168.56.0/24"])
        task_scope = configured.for_task_target("192.168.56.128/25")
        task_scope.validate_target("192.168.56.200")
        with self.assertRaises(TargetScopeError):
            task_scope.validate_target("192.168.56.10")
        with self.assertRaises(TargetScopeError):
            configured.for_task_target("192.168.57.0/24")


if __name__ == "__main__":
    unittest.main()
