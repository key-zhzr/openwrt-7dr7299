"""Offline logic and synthetic router tests, with no real network traffic."""
import argparse
import binascii
import hashlib
import json
from pathlib import Path
import shlex
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check_images as ci
import lab


class ImageChecks(unittest.TestCase):
    def setUp(self):
        self.pkgs = dict.fromkeys(ci.REQUIRED, "1")
        self.pkgs.update({"apk-openssl": "3", "kernel": ci.KERNEL + "~test", "mtwifi-cfg-ucode": "4-r1"})

    def manifest(self):
        return "\n".join(k + " - " + v for k, v in self.pkgs.items())

    def test_selected(self):
        self.assertEqual(ci.check_packages(self.manifest()), self.pkgs)

    def test_missing(self):
        self.pkgs.pop("mwan3")
        with self.assertRaisesRegex(ValueError, "mwan3"):
            ci.check_packages(self.manifest())

    def test_wrong_backend(self):
        self.pkgs["swconfig"] = "1"
        with self.assertRaisesRegex(ValueError, "swconfig"):
            ci.check_packages(self.manifest())

    def test_no_openappfilter(self):
        for name in ("kmod-oaf", "appfilter", "luci-app-oaf", "luci-i18n-oaf-zh-cn"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                ci.check_packages(self.manifest() + "\n" + name + " - 1")

    def test_digests(self):
        with TemporaryDirectory() as path:
            p = Path(path)
            sample = p / "sample.itb"
            sample.write_bytes(b"x")
            digest = hashlib.sha256(b"x").hexdigest()
            sums = p / "SHA256SUMS.txt"
            sums.write_text(digest + "  sample.itb\n")
            self.assertEqual(ci.verify_sums(p), {"sample.itb"})
            sample.write_bytes(b"y")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                ci.verify_sums(p)
            sums.write_text(digest + "  ../sample.itb\n")
            with self.assertRaisesRegex(ValueError, "entry"):
                ci.verify_sums(p)

    def test_fwtool(self):
        def metadata(board):
            payload = json.dumps({"supported_devices": [board],
                                  "version": {"board": ci.NAME, "target": "mediatek/filogic",
                                              "dist": "ImmortalWrt"}}).encode()
            b = b"prefix" + bytes(8) + payload
            return b + struct.pack(">4sIII", b"FWx0", binascii.crc32(b) ^ 0xffffffff,
                                   0x01000000, len(payload) + 24)
        valid = metadata(ci.BOARD)
        self.assertEqual(ci.check_metadata(valid)["board"], ci.NAME)
        with self.assertRaisesRegex(ValueError, "wrong sysupgrade"):
            ci.check_metadata(metadata("tplink,tl-7dr7299-v2"))
        with self.assertRaisesRegex(ValueError, "CRC"):
            ci.check_metadata(b"z" + valid[1:])

    def test_layout(self):
        tree = {"": {"compatible": ci.BOARD.encode() + b"\0"},
                "/switch": {"compatible": b"realtek,rtl8372n\0"}}
        for i, label in enumerate(b"lan1 lan2 lan3 lan4 lan5 lan6 sfp".split()):
            tree["/port@" + str(i)] = {"label": label}
        for name, pair in ci.LAYOUT.items():
            tree["/partition@" + name] = {"label": name.encode(), "reg": struct.pack(">II", *pair)}
        ci.check_board(tree)
        tree["/partition@ubi"]["reg"] = struct.pack(">II", 0x800000, 0x7800000)
        with self.assertRaisesRegex(ValueError, "NAND"):
            ci.check_board(tree)

    def test_invalid_fit(self):
        with self.assertRaisesRegex(ValueError, "FDT"):
            ci.check_fit(bytes(4096))


class Lab(unittest.TestCase):
    def test_targets_and_tags(self):
        self.assertEqual(lab.destination("192.168.5.2"), "192.168.5.2")
        for target in ["example.com", "1.1.1.1", "-x", "224.0.0.1", "0.0.0.0"]:
            with self.assertRaises(argparse.ArgumentTypeError):
                lab.destination(target)
        with self.assertRaises(argparse.ArgumentTypeError):
            lab.tag("=XXX()")

    def test_iperf(self):
        self.assertEqual(lab.parse_iperf('{"end":{"sum_received":{"bits_per_second":1255000000}}}'), 1255)
        with self.assertRaises(ValueError):
            lab.parse_iperf('{"error":"offline"}')

    def test_stats(self):
        data = lab.summarize([1, None, None, 2, None, 3, 4])
        self.assertEqual((data["median_ms"], data["missed"], data["p95_ms"],
                          data["max_consecutive_misses"]), (2.5, 3, 4, 2))
        self.assertIsNone(lab.summarize([None])["p95_ms"])

    def test_ping(self):
        with patch.object(lab.subprocess, "run") as command:
            command.return_value = subprocess.CompletedProcess([], 0, b"time=1.2 ms", b"")
            self.assertEqual(lab.ping_once("127.0.0.1"), 1.2)
            command.side_effect = subprocess.TimeoutExpired("ping", 0.95, stderr=b"Operation not permitted")
            with self.assertRaises(RuntimeError):
                lab.ping_once("127.0.0.1")


FAKES = """
uname() { echo 6.12.118; }
uci() { echo 0; }
apk() { return 0; }
ip() { echo up; }
iw() { printf 'Interface example\\n type AP\\n ssid DO_NOT_LOG\\n channel 36 (5180 MHz), width: 160 MHz\\n'; }
mwctl() { return 0; }
dnsmasq() { echo 'compile options: ipset nftset'; }
ubus() {
    case "$2" in
        *.a[46]) echo eth1 ;;
        *.b[46]) echo lan3 ;;
        *.c[46]) echo lan4 ;;
        *.d[46]) echo lan5 ;;
        *) return 1 ;;
    esac
}
jsonfilter() {
    read -r link
    case "$2" in
        @.up) echo true ;;
        @.l3_device) echo "$link" ;;
        *ipv6*) echo DO_NOT_LOG ;;
        *) echo DO_NOT_LOG ;;
    esac
}
iptables() { echo nf_tables; }
ip6tables() { echo nf_tables; }
ipset() { return 0; }
nft() { return 0; }
mwan3() { exit 99; }
wg() { echo DO_NOT_LOG; }
lua() { return 0; }
ruby() { return 0; }
jq() { return 0; }
iperf3() { return 0; }
ethtool() { return 0; }
pidof() { return 0; }
"""


class SimulatedRouter(unittest.TestCase):
    quad = ["quad", "lan6", "eth1:a4:a6", "lan3:b4:b6", "lan4:c4:c6", "lan5:d4:d6"]

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.script = Path(__file__).with_name("router-check.sh").read_text().replace(
            "root=''", "root=" + shlex.quote(folder.name) + "\n" + FAKES)
        self.write("tmp/sysinfo/board_name", ci.BOARD)
        self.write("proc/mtd", 'mtd5: 07780000 00020000 "ubi"')
        self.write("sys/module/mt_wifi/ok", "1")
        self.write("sys/class/net/br-lan/brif/lan6/ok", "1")
        for name in ci.REQUIRED:
            self.write("lib/apk/packages/" + name + ".list", "1")
        for port in "eth1 lan1 lan2 lan3 lan4 lan5 lan6 sfp".split():
            self.write("sys/class/net/" + port + "/speed", "2500" if port == "lan6" else "1000")
            self.write("sys/class/net/" + port + "/carrier", "1")
        for name in "a4 a6 b4 b6 c4 c6 d4 d6".split():
            self.write("var/run/mwan3track/" + name + "/STATUS", "online")

    def write(self, path, text):
        item = self.root / path
        item.parent.mkdir(parents=True, exist_ok=True)
        item.write_text(text + "\n")

    def simulate(self, args, expected):
        p = subprocess.run(["sh", "-s", "--", *args], input=self.script, text=True,
                           capture_output=True, timeout=15)
        self.assertEqual(p.returncode, expected, p.stdout + p.stderr)
        self.assertNotIn("DO_NOT_LOG", p.stdout + p.stderr)
        return p.stdout

    def test_board_stop(self):
        self.write("tmp/sysinfo/board_name", "different")
        self.simulate(["base"], 2)

    def test_first_boot(self):
        self.assertIn("5GHz ch 36 160 MHz", self.simulate(["base"], 0))

    def test_quad(self):
        self.simulate(self.quad, 0)

    def test_offline_ports(self):
        self.write("sys/class/net/lan4/carrier", "0")
        self.simulate(["ports", "lan6", "eth1", "lan3", "lan4", "lan5"], 0)
        self.simulate(self.quad, 1)

    def test_cpu_link_in_bridge(self):
        self.write("sys/class/net/br-lan/brif/eth2/ok", "1")
        self.assertIn("DSA", self.simulate(["ports", "lan6", "eth1", "lan3", "lan4", "lan5"], 1))

    def test_bridge_leak(self):
        self.write("sys/class/net/br-lan/brif/lan3/ok", "1")
        self.assertIn("仍在桥中", self.simulate(self.quad, 1))

    def test_ipv6_no_lease(self):
        self.script = self.script.replace("*ipv6*) echo DO_NOT_LOG", "*ipv6*) return 1")
        self.assertIn("IPv6 未确认", self.simulate(self.quad, 1))

    def test_failed_tracking(self):
        self.write("var/run/mwan3track/c6/STATUS", "offline")
        self.assertIn("lan4 IPv6 跟踪未在线", self.simulate(self.quad, 1))

    def test_duplicated_port(self):
        self.simulate(self.quad[:-1] + ["lan3:d4:d6"], 2)

    def test_bad_lan(self):
        self.write("sys/class/net/lan6/speed", "1000")
        self.assertIn("2500 Mbps", self.simulate(self.quad, 1))


if __name__ == "__main__":
    unittest.main()
