#!/usr/bin/env python3
"""Offline acceptance checks for the 128 MiB V1 four-WAN build. No flashing."""
import argparse
import binascii
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

BOARD = "tplink,tl-7dr7299-v1"
NAME = "tplink_tl-7dr7299-v1"
KERNEL = "6.12.118"
LIMIT = 96 * 1024**2
BASE = "dca94685cd73309b9902b1976aab4b2deccf86eb"
REQUIRED = set("""
kmod-dsa-rtl837x kmod-phy-rtl8261d kmod-sfp kmod-mt_wifi7 kmod-mt_hwifi
kmod-mt7992 mtwifi-cfg-ucode mwctl luci-app-mtwifi-cfg kmod-mediatek_hnat
kmod-tun kmod-inet-diag kmod-nft-tproxy kmod-nft-socket kmod-wireguard
wireguard-tools luci-proto-wireguard luci-app-openclash ruby ruby-yaml
ip-full ipset kmod-ipt-ipset kmod-nft-compat iptables-nft ip6tables-nft
kmod-ipt-conntrack-extra kmod-ipt-ipopt iptables-mod-conntrack-extra
iptables-mod-ipopt mwan3 luci-app-mwan3 dnsmasq-full lua libuci-lua
libubus-lua bash curl ca-bundle jq unzip luci-compat iperf3 ethtool
""".split())
FORBIDDEN = set("""
kmod-mt7996e kmod-switch-rtl837x swconfig opkg iptables-zz-legacy
ip6tables-zz-legacy ip-tiny dnsmasq kmod-oaf appfilter luci-app-oaf luci-app-appfilter
""".split())
LAYOUT = {"bl2": (0, 0x100000), "u-boot-env": (0x100000, 0x80000),
          "factory": (0x180000, 0x400000), "fip": (0x580000, 0x100000),
          "ubi": (0x880000, 0x7780000)}


def require(test, why):
    if not test:
        raise ValueError(why)


def number(data):
    return struct.unpack(">I", data)[0]


def fdt(buf):
    """Read the flattened device tree without running anything from the image."""
    magic, size, start, names, _, _, _, _, nsize, ssize = struct.unpack_from(">10I", buf)
    end = start + ssize
    require(magic == 0xd00dfeed and max(end, names + nsize) <= size <= len(buf),
            "FDT header or bounds")
    p, stack, tree = start, [], {}
    while p < end:
        token = number(buf[p:p+4])
        p += 4
        if token == 1:
            q = buf.index(b"\0", p, end)
            stack.append(buf[p:q].decode())
            p = (q + 4) & ~3
            path = "/".join(stack)
            require(path not in tree, "duplicate FDT node")
            tree[path] = {}
        elif token == 2:
            stack.pop()
        elif token == 3:
            length, offset = struct.unpack_from(">II", buf, p)
            p += 8
            require(stack and p + length <= end and offset < nsize, "FDT property bounds")
            q = buf.index(b"\0", names + offset, names + nsize)
            key = buf[names+offset:q].decode()
            entry = tree["/".join(stack)]
            require(key not in entry, "duplicate FDT property")
            entry[key] = buf[p:p+length]
            p = (p + length + 3) & ~3
        elif token == 9:
            require(not stack and "" in tree, "incomplete FDT")
            return tree, size
        else:
            require(token == 4, "unknown FDT token")
    raise ValueError("FDT is truncated")


def check_board(dt):
    require(dt[""]["compatible"].split(b"\0")[0] == BOARD.encode(), "wrong board in DTB")
    layout, labels = {}, set()
    for path, props in dt.items():
        label = props.get("label", b"").rstrip(b"\0")
        if "/partition@" in path and path.rsplit("/", 1)[1].startswith("partition@"):
            name = label.decode().lower()
            require(name not in layout, "duplicate partition")
            layout[name] = struct.unpack(">II", props["reg"])
        if "/port@" in path:
            labels.add(label)
    require(layout == LAYOUT, "unexpected NAND partitions: " + repr(layout))
    require(set(b"lan1 lan2 lan3 lan4 lan5 lan6 sfp".split()) <= labels, "DSA ports")
    require(any(b"realtek,rtl8372n" in d.get("compatible", b"").split(b"\0")
                for d in dt.values()), "missing RTL8372N")


def check_metadata(buf):
    magic, crc, tag, length = struct.unpack(">4sIII", buf[-16:])
    require(magic == b"FWx0" and tag == 0x01000000 and 24 < length <= len(buf),
            "missing or invalid fwtool trailer")
    require((binascii.crc32(buf[:-16]) ^ 0xffffffff) == crc, "fwtool CRC mismatch")
    meta = json.loads(buf[len(buf)-length+8:-16])
    v = meta["version"]
    require(meta["supported_devices"] == [BOARD] and v["board"] == NAME and
            v["target"] == "mediatek/filogic" and v["dist"] == "ImmortalWrt",
            "wrong sysupgrade device or target")
    return v


def check_fit(buf, recovery=False):
    require(0 < len(buf) <= LIMIT, "unexpected image size")
    tree, size = fdt(buf)
    config = tree["/configurations/" + tree["/configurations"]["default"].rstrip(b"\0").decode()]
    wanted = {"kernel": b"kernel", "fdt": b"flat_dt",
              "ramdisk" if recovery else "loadables": b"ramdisk" if recovery else b"filesystem"}
    result = {}
    for kind, typename in wanted.items():
        path = "/images/" + config[kind].rstrip(b"\0").decode()
        node = tree[path]
        require(node["type"] == typename + b"\0" and node["arch"] == b"arm64\0", path)
        if "data" in node:
            data = node["data"]
        else:
            start = (number(node["data-position"]) if "data-position" in node else
                     ((size + 3) & ~3) + number(node["data-offset"]))
            length = number(node["data-size"])
            require(size <= start < start+length <= len(buf), path + " data bounds")
            data = buf[start:start+length]
            if kind == "loadables":
                result["squashfs_offset"] = start
        hashes = set()
        for name, prop in tree.items():
            if not name.startswith(path + "/hash"):
                continue
            algo = prop["algo"].rstrip(b"\0").decode()
            require(algo in {"crc32", "sha1", "sha256"}, "unknown FIT checksum")
            digest = (struct.pack(">I", binascii.crc32(data)) if algo == "crc32"
                      else hashlib.new(algo, data).digest())
            require(digest == prop["value"], path + " " + algo + " mismatch")
            hashes.add(algo)
        require(data and "crc32" in hashes and hashes & {"sha1", "sha256"}, path + " hashes")
        if kind == "kernel":
            require(node["compression"] == b"lzma\0" and
                    ("Linux-" + KERNEL + "\0").encode() in node["description"], "wrong kernel")
        elif kind == "fdt":
            check_board(fdt(data)[0])
            result["dtb"] = hashlib.sha256(data).hexdigest()
        elif kind == "loadables":
            require(data.startswith(b"hsqs"), "unexpected root filesystem")
    if not recovery:
        result["metadata"] = check_metadata(buf)
    return result


def verify_sums(folder):
    listed = set()
    for line in (folder / "SHA256SUMS.txt").read_text().splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]([a-zA-Z0-9_.+~-]+)", line)
        require(m and m[2] not in {".", ".."} and m[2] not in listed, "bad checksum entry")
        item = folder / m[2]
        require(not item.is_symlink() and item.is_file(), "invalid file " + m[2])
        require(hashlib.sha256(item.read_bytes()).hexdigest() == m[1], m[2] + " SHA256 mismatch")
        listed.add(m[2])
    require(listed and listed == {p.name for p in folder.iterdir() if p.name not in ("SHA256SUMS.txt", ".DS_Store")},
            "empty, unlisted or missing artifact files (use a clean artifact directory)")
    return listed


def check_packages(manifest):
    items = {}
    for line in manifest.splitlines():
        key, sep, ver = line.partition(" - ")
        require(key and sep and ver and key not in items, "invalid manifest")
        items[key] = ver
    missing = sorted(REQUIRED - items.keys())
    require(not missing, "missing: " + ", ".join(missing))
    require(not FORBIDDEN.intersection(items), "conflicting: " + str(FORBIDDEN.intersection(items)))
    require(not any(k.startswith(("luci-i18n-oaf-", "luci-i18n-appfilter-")) for k in items),
            "unexpected OpenAppFilter translation")
    require(items.keys() & {"apk", "apk-openssl", "apk-mbedtls"}, "missing apk")
    require(items["mtwifi-cfg-ucode"] == "4-r1", "wrong mtwifi-cfg-ucode")
    require(items["kernel"].startswith(KERNEL + "~"), "kernel version mismatch")
    return items


def check_rootfs(image, offset, pkgs):
    def read(option, *files):
        proc = subprocess.run(["unsquashfs", "-processors", "1", "-o", str(offset),
                               option, str(image.resolve()), *files],
                              capture_output=True, timeout=60)
        require(proc.returncode == 0, "unsquashfs error: " + proc.stderr.decode(errors="replace")[:180])
        return proc.stdout

    listing = read("-ls").decode(errors="replace")
    paths = set(re.findall(r"^squashfs-root/(.*)$", listing, re.M))
    for entry in paths:
        require(not re.search(r"(?:^|/)(?:[0-9]+-?)?(?:oaf|appfilter|openappfilter)(?:$|[./_-])",
                              entry, re.I), "unexpected OpenAppFilter file: " + entry)
    db = read("-cat", "lib/apk/db/installed").decode()
    installed = dict(re.findall(r"^P:(.+)\nV:(.+)$", db, re.M))
    require(installed == pkgs and len(installed) == len(re.findall("^P:", db, re.M)),
            "manifest and SquashFS apk database disagree")
    for filename in ["mt_wifi.ko", "mt7992.ko", "rtl8372n_dsa.ko", "mtkhnat.ko",
                     "wireguard.ko", "tun.ko", "mwctl", "apk", "wg", "ip", "mwan3",
                     "ethtool", "iperf3", "ipset", "ruby"]:
        require(any(p.endswith("/" + filename) for p in paths), "missing file " + filename)
    require("etc/init.d/openclash" in paths, "OpenClash init script")
    require(not any(p.endswith(("/mt7996e.ko", "/swconfig", "/opkg")) for p in paths), "driver conflict")
    board = read("-cat", "etc/board.d/02_network")
    section = board.split(BOARD.encode() + b")", 1)[-1].split(b";;", 1)[0]
    require(b'"lan1 lan2 lan3 lan4 lan5 lan6 sfp" "eth1"' in section, "default LAN/WAN mapping")
    defaults = read("-cat", "etc/uci-defaults/99-7dr7299-settings")
    ip = re.search(rb"network.lan.ipaddr='([0-9.]+)/24'", defaults)
    require(ip, "missing management address")
    print("PASS  SquashFS installed DB, executables, drivers, LAN", ip[1].decode() + "/24")
    for path in ["lib/modules/" + KERNEL + "/mt_wifi.ko", "lib/firmware/WIFI_RAM_CODE_MT7992_1_1.bin"]:
        print("     ", path, hashlib.sha256(read("-cat", path)).hexdigest())


def inspect_build(folder, commit, rootfs=False):
    files = verify_sums(folder)
    require(not any(re.search(r"(oaf|appfilter).*\.apk$", name, re.I) for name in files),
            "unexpected OpenAppFilter attachment")
    require({"build.config", "build-revisions.txt", "sha256sums"} <= files, "missing build info")
    pins = dict(line.split("=", 1) for line in (folder / "build-revisions.txt").read_text().splitlines())
    require(pins["base"] == BASE and re.fullmatch("[0-9a-f]{40}", pins["recipe"]), "source pins")
    require(not commit or pins["recipe"] == commit, "unexpected recipe commit")
    cfg = set((folder / "build.config").read_text().splitlines())
    require(not any(re.match(r"CONFIG_PACKAGE_[^=]*(?:oaf|appfilter)[^=]*=[ym]$", s) for s in cfg),
            "unexpected OpenAppFilter package selection")
    for item in ["USE_APK", "IPV6", "PACKAGE_dnsmasq_full_ipset", "PACKAGE_dnsmasq_full_nftset"]:
        require("CONFIG_" + item + "=y" in cfg, "unselected " + item)
    suffix = "-squashfs-sysupgrade.itb"
    systems = [n for n in files if n.endswith("-" + NAME + suffix)]
    require(len(systems) == 1, "expected a single V1 sysupgrade")
    base = systems[0][:-len(suffix)]
    recovery = base + "-initramfs-recovery.itb"
    require({recovery, base + ".manifest"} <= files, "recovery or manifest missing")
    require({n for n in files if n.endswith(".itb")} == {systems[0], recovery}, "extra ITB")
    pkgs = check_packages((folder / (base + ".manifest")).read_text())
    system = check_fit((folder / systems[0]).read_bytes())
    ram = check_fit((folder / recovery).read_bytes(), True)
    require(system["dtb"] == ram["dtb"], "different DTBs")
    if rootfs:
        check_rootfs(folder / systems[0], system["squashfs_offset"], pkgs)
    print("PASS  SHA256 + FIT + fwtool, V1 / 128 MiB, UBI 119.5 MiB, RTL8372N DSA")
    print("PASS  recipe", pins["recipe"], "base", pins["base"])
    print("PASS ", len(pkgs), "packages. SquashFS offset", system["squashfs_offset"])
    for k in ("kernel", "kmod-mt_wifi7", "mtwifi-cfg-ucode", "mwan3", "luci-app-openclash",
              "wireguard-tools", "dnsmasq-full", "iperf3", "ethtool"):
        print("     ", k, pkgs[k])
    print("Offline integrity only. Bootloader compatibility and hardware are still untested.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--commit", help="expected full 40-character recipe SHA")
    parser.add_argument("--rootfs", action="store_true", help="also inspect the installed files via unsquashfs")
    args = parser.parse_args()
    try:
        inspect_build(args.folder, args.commit, args.rootfs)
    except (ValueError, KeyError, IndexError, OSError, struct.error, TypeError, subprocess.TimeoutExpired) as ex:
        sys.exit("FAIL  " + str(ex))
