#!/usr/bin/env python3
import unittest

from agent import classify_route, mask_ip, parse_traceroute


def hops(*asns):
    return [{"hop": i + 1, "ip": None, "ms": None, "asn": a} for i, a in enumerate(asns)]


class ClassifyTest(unittest.TestCase):
    def test_cn2_gia(self):
        primary, _ = classify_route(hops(13335, 4809, 4809, 4134 - 4134 + 4809))
        self.assertEqual(primary, "电信CN2 GIA")

    def test_cn2_gt_mixed(self):
        primary, lines = classify_route(hops(4809, 4134))
        self.assertEqual(primary, "电信CN2 GT")
        self.assertEqual(lines, ["电信CN2", "电信163"])

    def test_163(self):
        self.assertEqual(classify_route(hops(4134))[0], "电信163")

    def test_9929(self):
        self.assertEqual(classify_route(hops(4837, 9929))[0], "联通9929")

    def test_cmin2(self):
        self.assertEqual(classify_route(hops(58453, 58807))[0], "移动CMIN2")

    def test_prefix_fallback(self):
        h = [{"hop": 1, "ip": "59.43.1.1", "ms": 10, "asn": None}]
        self.assertEqual(classify_route(h)[0], "电信CN2 GIA")

    def test_unknown(self):
        self.assertEqual(classify_route(hops(13335))[0], "未识别")


class ParseTest(unittest.TestCase):
    def test_traceroute(self):
        text = """traceroute to 202.96.209.133, 30 hops max
 1  10.0.0.1  0.5 ms
 2  * * *
 3  59.43.10.1  120.3 ms
"""
        out = parse_traceroute(text)
        self.assertEqual([h["hop"] for h in out], [1, 2, 3])
        self.assertEqual(out[1]["ip"], None)
        self.assertEqual(out[2]["ip"], "59.43.10.1")
        self.assertEqual(out[2]["ms"], 120.3)

    def test_mask(self):
        self.assertEqual(mask_ip("1.2.3.4"), "1.2.3.*")


if __name__ == "__main__":
    unittest.main()
