#!/usr/bin/env python3
"""Local IPv4 LAN checks for macOS/Linux. No discovery, remote commands or saved addresses."""
import argparse
import csv
import datetime as dt
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time

NETWORKS = [ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12",
                                             "192.168.0.0/16", "127.0.0.0/8")]


def destination(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("请填自己的局域网 IPv4 地址") from exc
    if not any(address in net and address not in (net.network_address, net.broadcast_address)
               for net in NETWORKS):
        raise argparse.ArgumentTypeError("仅允许私有局域网或本机地址")
    return str(address)


def bounded(lo, hi):
    def check(s):
        x = int(s)
        if not lo <= x <= hi:
            raise argparse.ArgumentTypeError("范围 %s 到 %s" % (lo, hi))
        return x
    return check


def tag(value):
    if not re.fullmatch(r"[\w][\w.-]{0,47}", value):
        raise argparse.ArgumentTypeError("标签只允许中英文、数字、下划线、点或短横线，首字符用文字或数字")
    return value


def stamp():
    return dt.datetime.now().astimezone().isoformat(timespec="milliseconds")


def ping_once(addr):
    try:
        p = subprocess.run(["ping", "-n", "-c", "1", addr], timeout=0.95,
                           capture_output=True, env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired as err:
        if err.stderr and (b"permitted" in err.stderr or b"ermission" in err.stderr):
            raise RuntimeError("本机不允许 ICMP，无法进行断线测试") from err
        return None
    if p.returncode == 0:
        m = re.search(rb"time[=<]\s*([\d.]+)\s*ms", p.stdout)
        if not m:
            raise ValueError("无法识别系统 ping 输出")
        return float(m[1])
    if p.stderr:
        raise RuntimeError("系统 ping 报错，请检查本机网络和 ICMP 权限")
    return None


def summarize(samples):
    good = sorted(x for x in samples if x is not None)
    longest = current = 0
    for item in samples:
        current = current + 1 if item is None else 0
        longest = max(longest, current)
    return {"samples": len(samples), "missed": len(samples)-len(good),
            "max_consecutive_misses": longest,
            "median_ms": statistics.median(good) if good else None,
            "p95_ms": good[math.ceil(0.95*len(good))-1] if good else None}


def monitor(args, writer, stream):
    writer.writerow(["time", "tag", "elapsed_s", "rtt_ms", "result"])
    samples = []
    start = time.monotonic()
    missed_slots = 0
    try:
        for ix in range(args.seconds):
            delay = start + ix - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            now = time.monotonic() - start
            if now - ix >= 1:
                missed_slots += 1
                continue
            moment = stamp()
            ms = ping_once(args.target)
            writer.writerow([moment, args.tag, round(now, 3), ms, "ok" if ms is not None else "timeout"])
            samples.append(ms)
            stream.flush()
            if ms is None or len(samples) % 60 == 0:
                print(moment, "timeout" if ms is None else "rtt %.2f ms" % ms, flush=True)
    except KeyboardInterrupt:
        print("用户提前结束采样")
        missed_slots += 1
    report = summarize(samples)
    report["unmeasured_slots"] = missed_slots
    print(json.dumps(report, ensure_ascii=False))
    return int(bool(report["missed"] or missed_slots or not samples))


def parse_iperf(payload):
    data = json.loads(payload)
    if "error" in data:
        raise ValueError("iperf3 失败，请检查服务器和端口")
    speed = float(data["end"]["sum_received"]["bits_per_second"]) / 1e6
    if not math.isfinite(speed) or speed <= 0:
        raise ValueError("吞吐量无效")
    return round(speed, 2)


def throughput(args, writer, stream):
    writer.writerow(["time", "tag", "run", "direction", "streams", "seconds", "Mbps"])
    results = {"download": [], "upload": []}
    for i in range(args.repeats):
        for direction, values in results.items():
            command = ["iperf3", "-c", args.target, "-p", str(args.port), "-J",
                       "-P", str(args.streams), "-t", str(args.seconds)]
            if direction == "download":
                command.append("-R")
            p = subprocess.run(command, capture_output=True, timeout=args.seconds+20)
            if p.returncode:
                raise RuntimeError("iperf3 失败，请核对有线服务器、连接和端口")
            mbps = parse_iperf(p.stdout)
            values.append(mbps)
            print(i+1, direction, mbps, "Mbps", flush=True)
            writer.writerow([stamp(), args.tag, i+1, direction, args.streams, args.seconds, mbps])
            stream.flush()
    for name, values in results.items():
        print(name, "中位数", round(statistics.median(values), 2), "Mbps")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    for cmd in ("monitor", "speed"):
        p = commands.add_parser(cmd)
        p.add_argument("target", type=destination)
        p.add_argument("--tag", type=tag, required=True)
        p.add_argument("--out", type=Path, required=True, help="新的 CSV 文件，拒绝覆盖")
        if cmd == "monitor":
            p.add_argument("--seconds", type=bounded(1, 86400), default=120)
        else:
            p.add_argument("--port", type=bounded(1024, 65535), default=5201)
            p.add_argument("--seconds", type=bounded(1, 60), default=15)
            p.add_argument("--streams", type=bounded(1, 8), default=4)
            p.add_argument("--repeats", type=bounded(1, 10), default=3)
    args = parser.parse_args()
    program = "ping" if args.command == "monitor" else "iperf3"
    if not shutil.which(program):
        parser.error("未找到 " + program)
    with args.out.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        return (monitor if args.command == "monitor" else throughput)(args, writer, stream)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, KeyError, ValueError, subprocess.TimeoutExpired) as err:
        sys.exit("FAIL  " + str(err))
