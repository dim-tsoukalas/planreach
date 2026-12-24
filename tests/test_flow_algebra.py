"""Unit tests for exact packet-space interval algebra (IntervalSet, IPSet, PortSet, FlowSpace)."""

from __future__ import annotations

import unittest

from planreach.models.flow import FlowSpace, IntervalSet, IPSet, PortSet, normalize_protocol


class TestFlowAlgebra(unittest.TestCase):
    def test_interval_set_normalization_and_ops(self) -> None:
        a = IntervalSet([(10, 20), (1, 5), (6, 9)])  # (1,5) and (6,9) are adjacent -> (1,20)
        self.assertEqual(a.intervals, ((1, 20),))

        b = IntervalSet([(5, 12), (18, 25)])
        self.assertEqual(a.intersect(b).intervals, ((5, 12), (18, 20)))
        self.assertEqual(a.subtract(b).intervals, ((1, 4), (13, 17)))
        self.assertTrue(IntervalSet([(2, 4), (14, 16)]).is_subset(a.subtract(b)))

    def test_ipset_cidr_containment_and_subtraction(self) -> None:
        vpc = IPSet.from_cidr("10.0.0.0/16")
        sub = IPSet.from_cidr("10.0.1.0/24")
        self.assertTrue(sub.is_subset(vpc))
        self.assertFalse(vpc.is_subset(sub))

        rem = vpc.subtract(sub)
        self.assertFalse(rem.is_empty())
        self.assertTrue(rem.intersect(sub).is_empty())
        self.assertEqual(rem.union(sub), vpc)

    def test_ipset_ipv6_support(self) -> None:
        any6 = IPSet.from_cidr("::/0")
        sub6 = IPSet.from_cidr("2001:db8::/32")
        self.assertTrue(any6.contains_internet())
        self.assertTrue(sub6.is_subset(any6))
        self.assertEqual(any6.intersect(sub6), sub6)

    def test_portset_parsing_and_ephemeral(self) -> None:
        ports = PortSet.from_spec("80,443,8000-8080")
        self.assertTrue(ports.intervals.contains(80))
        self.assertTrue(ports.intervals.contains(443))
        self.assertTrue(ports.intervals.contains(8050))
        self.assertFalse(ports.intervals.contains(22))

        ephem = PortSet.ephemeral_aws()
        self.assertFalse(ephem.intervals.contains(443))
        self.assertTrue(ephem.intervals.contains(1024))
        self.assertTrue(ephem.intervals.contains(65535))

    def test_flow_space_exact_2d_subtraction_and_all_protocol(self) -> None:
        # Broad rule: ALLOW all protocols on 10.0.0.0/16 all ports
        broad = FlowSpace.from_rule("-1", IPSet.from_cidr("10.0.0.0/16"), PortSet.all())
        # Narrow rule: DENY tcp/5432 on 10.0.2.0/24
        narrow = FlowSpace.from_rule("tcp", IPSet.from_cidr("10.0.2.0/24"), PortSet.from_spec("5432"))

        # Narrow is 100% shadowed by broad
        self.assertTrue(narrow.subtract(broad).is_empty())
        self.assertEqual(narrow.intersect(broad), narrow)

        # Partial subtraction: 10.0.0.0/16 tcp/80-443 minus 10.0.1.0/24 tcp/443
        a = FlowSpace.from_rule("tcp", IPSet.from_cidr("10.0.0.0/16"), PortSet.from_spec("80-443"))
        b = FlowSpace.from_rule("tcp", IPSet.from_cidr("10.0.1.0/24"), PortSet.from_spec("443"))
        diff = a.subtract(b)
        self.assertFalse(diff.is_empty())
        self.assertTrue(diff.intersect(b).is_empty())
        self.assertEqual(diff.union(b), a)

    def test_normalize_protocol(self) -> None:
        self.assertEqual(normalize_protocol("-1"), "all")
        self.assertEqual(normalize_protocol("6"), "tcp")
        self.assertEqual(normalize_protocol("17"), "udp")
        self.assertEqual(normalize_protocol("1"), "icmp")


if __name__ == "__main__":
    unittest.main()
