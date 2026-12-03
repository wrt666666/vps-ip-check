#!/usr/bin/env python3
import unittest

from agent import (check_claimed, classify_route, mask_ip,
                   parse_forward_result, parse_traceroute, parse_unlock)
from server import share_svg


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


class UnlockTest(unittest.TestCase):
    def test_netflix_yes(self):
        u = parse_unlock("Netflix", 200, "https://www.netflix.com/title/80018499",
                         '{"country":"US"}')
        self.assertEqual((u["status"], u["region"]), ("yes", "US"))

    def test_netflix_partial(self):
        u = parse_unlock("Netflix", 404, "https://www.netflix.com/title/80018499", "")
        self.assertEqual(u["status"], "partial")

    def test_chatgpt_blocked(self):
        u = parse_unlock("ChatGPT", 200, "https://chatgpt.com/",
                         "unsupported_country")
        self.assertEqual(u["status"], "no")

    def test_unknown_on_challenge(self):
        u = parse_unlock("ChatGPT", 403, "https://chatgpt.com/", "challenge")
        self.assertEqual(u["status"], "unknown")


class ClaimedTest(unittest.TestCase):
    def test_mismatch(self):
        routes = [{"carrier": "电信", "line": "电信163"},
                  {"carrier": "联通", "line": "联通4837"}]
        out = check_claimed("CN2 GIA", routes)
        self.assertEqual([c["match"] for c in out], [False, False])

    def test_match_cn2_family(self):
        routes = [{"carrier": "电信", "line": "电信CN2 GT"}]
        self.assertTrue(check_claimed("CN2", routes)[0]["match"])

    def test_unknown_line(self):
        routes = [{"carrier": "移动", "line": "未识别"}]
        self.assertIsNone(check_claimed("CMIN2", routes)[0]["match"])


class ForwardTest(unittest.TestCase):
    def test_parse_globalping(self):
        entry = {
            "probe": {"city": "Shanghai", "network": "China Telecom", "asn": 4134},
            "result": {"status": "finished", "rawOutput":
                       "traceroute to 203.0.113.10, 20 hops max\n"
                       " 1  192.168.1.1 (192.168.1.1)  1.0 ms\n"
                       " 5  202.97.10.1 (202.97.10.1)  30.0 ms\n"},
        }
        out = parse_forward_result("电信", entry)
        self.assertEqual(out["city"], "Shanghai")
        self.assertEqual(len(out["hops"]), 2)
        self.assertEqual(classify_route(out["hops"])[0], "电信163")


class ShareSvgTest(unittest.TestCase):
    def test_escapes_and_contains(self):
        svg = share_svg({"conclusion": "电信回程 <CN2> & 测试", "ipv4": "1.2.3.*",
                         "created_at": "2026-12-03T00:00:00",
                         "routes": [{"carrier": "电信", "line": "电信CN2 GIA",
                                     "ping": {"avg_ms": 120, "loss_pct": 0}}],
                         "unlock": [{"service": "Netflix", "status": "yes"}]})
        self.assertIn("&lt;CN2&gt;", svg)
        self.assertIn("Netflix", svg)
        self.assertNotIn("<CN2>", svg)


if __name__ == "__main__":
    unittest.main()
