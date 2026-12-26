"""Command-line interface: python -m portscan TARGET [options]"""

import argparse
import asyncio
import csv
import json
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from .ports import parse_ports
from .scanner import CLOSED, FILTERED, OPEN, scan
from .targets import MAX_HOSTS_DEFAULT, NotAuthorised, TargetError, check_authorised, expand

GREEN, YELLOW, RED, DIM, RESET = "\033[92m", "\033[93m", "\033[91m", "\033[2m", "\033[0m"

# Windows retries a connection about 2 seconds after it is refused before
# reporting it, so a shorter timeout would mislabel closed ports as filtered.
DEFAULT_TIMEOUT = 2.5 if sys.platform == "win32" else 1.0


def table(results, show_closed, colour):
    c = (lambda code, t: f"{code}{t}{RESET}") if colour else (lambda code, t: t)
    shown = [r for r in results if r.state == OPEN or show_closed]
    lines = []
    for host in dict.fromkeys(r.host for r in results):
        mine = [r for r in shown if r.host == host]
        ip = next(r.ip for r in results if r.host == host)
        lines.append("")
        lines.append(f"Host: {host}" + (f" ({ip})" if ip != host else ""))
        if not mine:
            lines.append("  No open ports found.")
            continue
        lines.append(f"  {'PORT':<9}{'STATE':<10}{'SERVICE':<15}DETAILS")
        for r in mine:
            state = {OPEN: c(GREEN, f"{r.state:<10}"), CLOSED: c(DIM, f"{r.state:<10}"),
                     FILTERED: c(YELLOW, f"{r.state:<10}")}[r.state]
            lines.append(f"  {str(r.port) + '/tcp':<9}{state}{r.service:<15}{r.banner}")
            if r.risk:
                lines.append(f"  {'':<34}" + c(RED, f"⚠ {r.risk}"))
    return "\n".join(lines)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(
        prog="portscan",
        description="Fast TCP port scanner with service detection. Only scan systems you own or have "
                    "permission to test.")
    p.add_argument("targets", nargs="+", help="host name, IP address or range (e.g. 127.0.0.1, 192.168.1.0/24)")
    p.add_argument("-p", "--ports", default="top100",
                   help="ports: '22,80,443', '1-1024', 'quick', 'top100' (default) or 'all'")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                   help=f"seconds to wait per port (default {DEFAULT_TIMEOUT})")
    p.add_argument("--concurrency", type=int, default=200, help="connections at the same time (default 200)")
    p.add_argument("--rate", type=float, default=0, help="maximum new connections per second (default: no limit)")
    p.add_argument("--no-banners", action="store_true", help="only check open/closed, do not identify services")
    p.add_argument("--show-closed", action="store_true", help="also list closed and filtered ports")
    p.add_argument("--max-hosts", type=int, default=MAX_HOSTS_DEFAULT, help="largest range allowed (default 256)")
    p.add_argument("--json", metavar="FILE", help="save results as JSON")
    p.add_argument("--csv", metavar="FILE", help="save results as CSV")
    p.add_argument("--no-colour", action="store_true")
    p.add_argument("--i-have-permission", action="store_true",
                   help="confirm you are authorised to scan public internet addresses")
    args = p.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        targets = []
        for t in args.targets:
            for label, ip in expand(t, args.max_hosts):
                check_authorised(label, ip, args.i_have_permission)
                targets.append((label, ip))
    except NotAuthorised as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3
    except (TargetError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    colour = not args.no_colour and sys.stdout.isatty()
    total = len(targets) * len(ports)
    print(f"Scanning {len(targets)} host(s), {len(ports)} port(s) each ({total:,} checks) "
          f"at {datetime.now():%Y-%m-%d %H:%M:%S}")

    def progress(done, total_):
        if sys.stderr.isatty() and (done % 50 == 0 or done == total_):
            print(f"\r  progress: {done:,}/{total_:,}", end="", file=sys.stderr, flush=True)

    start = time.perf_counter()
    try:
        results = asyncio.run(scan(targets, ports, args.timeout, args.concurrency, args.rate,
                                   not args.no_banners, progress))
    except KeyboardInterrupt:
        print("\nScan cancelled.")
        return 130
    if sys.stderr.isatty():
        print(file=sys.stderr)
    elapsed = time.perf_counter() - start

    print(table(results, args.show_closed, colour))
    counts = Counter(r.state for r in results)
    print(f"\nDone in {elapsed:.1f}s: {counts[OPEN]} open, {counts[CLOSED]} closed, {counts[FILTERED]} filtered.")
    risky = [r for r in results if r.state == OPEN and r.risk]
    if risky:
        print(f"{len(risky)} open port(s) are commonly risky. Make sure they are meant to be reachable.")

    for out in (args.json, args.csv):
        if out:
            Path(out).parent.mkdir(parents=True, exist_ok=True)
    if args.json:
        Path(args.json).write_text(json.dumps({
            "scanned_at": datetime.now().isoformat(timespec="seconds"), "ports": args.ports,
            "elapsed_seconds": round(elapsed, 2), "results": [r.to_dict() for r in results],
        }, indent=2), encoding="utf-8")
        print(f"JSON saved to {args.json}")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(results[0].to_dict()) if results else ["host"])
            w.writeheader()
            w.writerows(r.to_dict() for r in results)
        print(f"CSV saved to {args.csv}")
    return 0
