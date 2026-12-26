"""The asynchronous TCP connect scanner.

For each port we try to open a normal TCP connection (the same thing a web
browser does), with a timeout:

  * connection accepted  -> OPEN      (a program is listening)
  * connection refused   -> CLOSED    (the computer answered "nothing here")
  * no answer / timeout  -> FILTERED  (a firewall probably dropped it)

asyncio lets hundreds of these attempts wait at the same time, so scanning
1,000 ports takes seconds instead of minutes. A semaphore caps how many run
at once and an optional rate limit spaces them out, so we do not flood the
network or the target.

For open ports we also "grab the banner": many services introduce
themselves (an SSH server sends "SSH-2.0-OpenSSH_9.6"), and web servers
reveal themselves in the "Server:" header.
"""

import asyncio
import errno
import re
import ssl
import time
from dataclasses import asdict, dataclass

from .ports import HTTP_PORTS, RISKY, TLS_PORTS, service_name

OPEN, CLOSED, FILTERED = "open", "closed", "filtered"


@dataclass
class PortResult:
    host: str
    ip: str
    port: int
    state: str
    service: str
    banner: str = ""
    risk: str = ""
    latency_ms: float | None = None

    def to_dict(self):
        return asdict(self)


class RateLimiter:
    def __init__(self, per_second):
        self.interval = 1.0 / per_second if per_second else 0
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self):
        if not self.interval:
            return
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(now, self._next) + self.interval


def _clean(data):
    text = data.decode("utf-8", "replace")
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text)  # strip control characters (terminal safety)
    return " ".join(text.split())[:120]


def _http_summary(data):
    text = data.decode("latin-1", "replace")
    status = text.split("\r\n", 1)[0]
    parts = [status.strip()]
    for header in ("Server", "X-Powered-By", "X-elastic-product"):   # headers that name the product
        m = re.search(rf"^{header}:\s*(.+)$", text, re.I | re.M)
        if m:
            parts.append(f"{header}: {m.group(1).strip()}")
    return _clean(" | ".join(parts).encode())


async def grab_banner(host_label, ip, port, timeout):
    """Politely ask an open port what it is. Returns a short text, or ''."""
    tls = port in TLS_PORTS
    ctx = None
    if tls:
        # We only want to identify the service, not trust it, so certificates are not verified here.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx, server_hostname=host_label if tls else None), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return "TLS service (handshake failed)" if tls else ""
    try:
        if port in HTTP_PORTS or tls:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host_label}\r\nUser-Agent: portscan/1.0\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout)
            if data.startswith(b"HTTP/"):
                return ("TLS · " if tls else "") + _http_summary(data)
            return ("TLS · " if tls else "") + _clean(data) if data else ("TLS service" if tls else "")
        data = await asyncio.wait_for(reader.read(1024), timeout)   # services that speak first (SSH, FTP, SMTP)
        return _http_summary(data) if data.startswith(b"HTTP/") else _clean(data)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return ""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass


async def probe(host_label, ip, port, timeout, banners):
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except ConnectionRefusedError:
        return PortResult(host_label, ip, port, CLOSED, service_name(port))
    except (asyncio.TimeoutError, OSError) as exc:
        # Windows reports a refused connection as OSError 1225 / WSAECONNREFUSED.
        if isinstance(exc, OSError) and getattr(exc, "winerror", None) in (1225, 10061) \
                or getattr(exc, "errno", None) == errno.ECONNREFUSED:
            return PortResult(host_label, ip, port, CLOSED, service_name(port))
        return PortResult(host_label, ip, port, FILTERED, service_name(port))
    latency = round((time.perf_counter() - start) * 1000, 1)
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    banner = await grab_banner(host_label, ip, port, timeout) if banners else ""
    return PortResult(host_label, ip, port, OPEN, service_name(port), banner, RISKY.get(port, ""), latency)


async def scan(targets, ports, timeout=1.0, concurrency=200, rate=0, banners=True, progress=None):
    """Scan every (label, ip) in targets on every port. Returns a list of PortResult."""
    semaphore = asyncio.Semaphore(concurrency)
    limiter = RateLimiter(rate)
    total = len(targets) * len(ports)
    done = 0

    async def one(label, ip, port):
        nonlocal done
        async with semaphore:
            await limiter.wait()
            result = await probe(label, ip, port, timeout, banners)
        done += 1
        if progress:
            progress(done, total)
        return result

    tasks = [one(label, ip, port) for label, ip in targets for port in ports]
    results = await asyncio.gather(*tasks)
    return sorted(results, key=lambda r: (r.ip, r.port))
