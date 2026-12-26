"""Scanner tests against tiny servers started on this computer (127.0.0.1) only."""

import asyncio
import socket

import pytest

from portscan import scanner
from portscan.scanner import CLOSED, FILTERED, OPEN, RateLimiter, probe, scan


def free_port():
    """A port that nothing is listening on (bound and released straight away)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def start_servers():
    async def ssh_like(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6 TestServer\r\n")
        await writer.drain()
        writer.close()

    async def http_like(reader, writer):
        await reader.read(1024)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()

    async def silent(reader, writer):
        await asyncio.sleep(0.5)
        writer.close()

    servers = [await asyncio.start_server(h, "127.0.0.1", 0) for h in (ssh_like, http_like, silent)]
    ports = [s.sockets[0].getsockname()[1] for s in servers]
    return servers, ports


def test_open_closed_and_banners(monkeypatch):
    async def run():
        servers, (ssh_port, http_port, silent_port) = await start_servers()
        monkeypatch.setattr(scanner, "HTTP_PORTS", {http_port})  # treat our test port as a web port
        closed_port = free_port()
        try:
            # 2.5 s because Windows takes about 2 s to report a refused connection.
            results = await scan([("localhost", "127.0.0.1")], [ssh_port, http_port, silent_port, closed_port],
                                 timeout=2.5)
        finally:
            for s in servers:
                s.close()
        return {r.port: r for r in results}, ssh_port, http_port, silent_port, closed_port

    results, ssh_port, http_port, silent_port, closed_port = asyncio.run(run())
    assert results[ssh_port].state == OPEN
    assert results[ssh_port].banner == "SSH-2.0-OpenSSH_9.6 TestServer"
    assert results[http_port].state == OPEN
    assert results[http_port].banner == "HTTP/1.1 200 OK | Server: nginx/1.25.3"
    assert results[silent_port].state == OPEN and results[silent_port].banner == ""
    assert results[closed_port].state == CLOSED


def test_unanswered_port_is_filtered():
    # 192.0.2.0/24 is reserved for documentation and never answers.
    result = asyncio.run(probe("test", "192.0.2.1", 80, 0.3, banners=False))
    assert result.state == FILTERED


def test_banner_strips_terminal_control_characters():
    assert scanner._clean(b"evil\x1b[31mred\x07\x00 banner") == "evil[31mred banner"


def test_risky_ports_are_flagged():
    from portscan.ports import RISKY
    assert "WannaCry" in RISKY[445] and 3389 in RISKY


def test_rate_limiter_spaces_out_connections():
    async def run():
        limiter = RateLimiter(20)  # 20 per second = one every 50 ms
        loop = asyncio.get_running_loop()
        start = loop.time()
        await asyncio.gather(*(limiter.wait() for _ in range(6)))
        return loop.time() - start
    assert asyncio.run(run()) >= 0.24


def test_concurrency_cap(monkeypatch):
    active = peak = 0

    async def fake_probe(label, ip, port, timeout, banners):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        return scanner.PortResult(label, ip, port, CLOSED, "x")

    monkeypatch.setattr(scanner, "probe", fake_probe)
    asyncio.run(scan([("h", "127.0.0.1")], list(range(1, 101)), concurrency=7))
    assert peak == 7
