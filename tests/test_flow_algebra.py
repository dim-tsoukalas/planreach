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

    def test_interval_set_boolean_algebra_properties(self) -> None:
        """Seeded randomized property checks for IntervalSet normalization & Boolean set laws."""
        import random

        rng = random.Random(2026)
        universe = IntervalSet([(0, 100)])

        def _rand_iset() -> IntervalSet:
            k = rng.randint(0, 6)
            raw = []
            for _ in range(k):
                a = rng.randint(0, 100)
                b = rng.randint(a, min(100, a + rng.randint(0, 25)))
                raw.append((a, b))
            return IntervalSet(raw)

        for _ in range(150):
            a, b, c = _rand_iset(), _rand_iset(), _rand_iset()

            # Normalization invariant: sorted, non-overlapping, non-adjacent
            for s in (a, a.union(b), a.intersect(b), a.subtract(b)):
                for prev, cur in zip(s.intervals, s.intervals[1:]):
                    self.assertLess(prev[1] + 1, cur[0], f"Non-canonical intervals: {s.intervals}")

            # Commutativity & idempotence
            self.assertEqual(a.union(b), b.union(a))
            self.assertEqual(a.intersect(b), b.intersect(a))
            self.assertEqual(a.union(a), a)
            self.assertEqual(a.intersect(a), a)

            # Associativity & distributivity
            self.assertEqual(a.union(b).union(c), a.union(b.union(c)))
            self.assertEqual(a.intersect(b).intersect(c), a.intersect(b.intersect(c)))
            self.assertEqual(a.intersect(b.union(c)), a.intersect(b).union(a.intersect(c)))

            # Subtraction partition & disjointness
            self.assertTrue(a.subtract(a).is_empty())
            self.assertTrue(a.subtract(b).intersect(b).is_empty())
            self.assertEqual(a.subtract(b).union(a.intersect(b)), a)

            # De Morgan over bounded universe U: U \ (A U B) == (U \ A) ∩ (U \ B)
            self.assertEqual(
                universe.subtract(a.union(b)),
                universe.subtract(a).intersect(universe.subtract(b)),
            )

            # Subset equivalence: A ⊆ B  <=>  A \ B == ∅
            self.assertEqual(a.is_subset(b), a.subtract(b).is_empty())

    def test_ipset_split_cidr_equivalence_and_set_laws(self) -> None:
        """Verify split-CIDR exact equivalence (IPv4 & IPv6) and IPSet set-algebra identities."""
        import ipaddress
        import random

        # Exact IPv4 & IPv6 split equivalence: every /n network equals union of its two /(n+1) halves
        sample_nets = [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "198.51.100.0/24",
            "::/0",
            "2001:db8::/32",
            "fc00::/7",
        ]
        for cidr in sample_nets:
            net = ipaddress.ip_network(cidr)
            halves = list(net.subnets(prefixlen_diff=1))
            whole = IPSet.from_cidr(cidr)
            split_union = IPSet.from_cidr(str(halves[0])).union(IPSet.from_cidr(str(halves[1])))
            self.assertEqual(whole, split_union, f"Split CIDR mismatch for {cidr}")
            self.assertTrue(
                IPSet.from_cidr(str(halves[0])).intersect(IPSet.from_cidr(str(halves[1]))).is_empty()
            )

        # Public internet vs private/reserved disjointness & partition
        pub_v4 = IPSet.public_ipv4()
        priv_v4 = IPSet.from_cidrs(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
        self.assertTrue(pub_v4.intersect(priv_v4).is_empty())

        # Randomized IPSet set-algebra checks over realistic CIDRs
        rng = random.Random(2026)
        pool = [
            "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8", "10.0.0.0/16", "10.0.1.0/24",
            "172.16.0.0/16", "192.168.1.0/24", "8.8.8.0/24", "1.1.1.1/32",
            "::/1", "8000::/1", "2001:db8::/32", "2001:db8:1::/48", "fc00::/7",
        ]
        for _ in range(80):
            a = IPSet.from_cidrs(rng.sample(pool, rng.randint(1, 4)))
            b = IPSet.from_cidrs(rng.sample(pool, rng.randint(1, 4)))
            self.assertEqual(a.union(b), b.union(a))
            self.assertEqual(a.intersect(b), b.intersect(a))
            self.assertTrue(a.subtract(b).intersect(b).is_empty())
            self.assertEqual(a.subtract(b).union(a.intersect(b)), a)
            self.assertEqual(a.is_subset(b), a.subtract(b).is_empty())

    def test_flow_space_randomized_2d_algebra_laws(self) -> None:
        """Seeded randomized 2D FlowSpace set-algebra properties (union, intersect, subtract)."""
        import random

        rng = random.Random(2026)
        cidrs = ["0.0.0.0/0", "10.0.0.0/16", "10.0.1.0/24", "10.0.2.0/24", "192.168.0.0/16", "::/0", "2001:db8::/32"]
        ports = ["80", "443", "80-443", "1024-65535", "5432", "8000-9000", "all"]
        protos = ["tcp", "udp", "icmp", "all"]

        def _rand_space() -> FlowSpace:
            fs = FlowSpace.empty()
            for _ in range(rng.randint(1, 4)):
                fs = fs.union(
                    FlowSpace.from_rule(
                        rng.choice(protos),
                        IPSet.from_cidr(rng.choice(cidrs)),
                        PortSet.from_spec(rng.choice(ports)),
                    )
                )
            return fs

        for _ in range(60):
            a, b = _rand_space(), _rand_space()
            self.assertEqual(a.union(b), b.union(a))
            self.assertEqual(a.intersect(b), b.intersect(a))
            self.assertTrue(a.subtract(a).is_empty())
            self.assertTrue(a.subtract(b).intersect(b).is_empty())
            self.assertEqual(a.subtract(b).union(a.intersect(b)), a)
            self.assertEqual(a.is_subset(b), a.subtract(b).is_empty())


if __name__ == "__main__":
    unittest.main()
