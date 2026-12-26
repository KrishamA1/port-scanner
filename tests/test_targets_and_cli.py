import json
import socket

import pytest

from portscan.cli import main
from portscan.ports import parse_ports
from portscan.targets import NotAuthorised, TargetError, check_authorised, expand


@pytest.mark.parametrize("spec,expected", [
    ("22,80,443", [22, 80, 443]),
    ("20-23", [20, 21, 22, 23]),
    ("443, 80,80", [80, 443]),
    ("25-20", [20, 21, 22, 23, 24, 25]),
])
def test_parse_ports(spec, expected):
    assert parse_ports(spec) == expected


def test_port_presets():
    assert len(parse_ports("top100")) == 100
    assert 3389 in parse_ports("quick")
    assert len(parse_ports("all")) == 65535


@pytest.mark.parametrize("bad", ["0", "70000", "abc"])
def test_bad_ports_rejected(bad):
    with pytest.raises(ValueError):
        parse_ports(bad)


def test_expand_cidr_and_limit():
    assert [ip for _, ip in expand("192.168.1.0/30")] == ["192.168.1.1", "192.168.1.2"]
    with pytest.raises(TargetError):
        expand("10.0.0.0/16")                         # 65,534 hosts: over the default limit
    assert len(expand("10.0.0.0/23", max_hosts=600)) == 510


def test_expand_hostname():
    assert expand("localhost")[0][1] in ("127.0.0.1", "::1")


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "10.1.2.3", "192.168.0.10", "172.16.5.5", "fd00::1"])
def test_local_and_private_targets_allowed(ip):
    check_authorised(ip, ip, permission=False)


def test_practice_host_allowed():
    check_authorised("scanme.nmap.org", "45.33.32.156", permission=False)


def test_public_target_refused_without_permission():
    with pytest.raises(NotAuthorised, match="Computer Misuse Act"):
        check_authorised("8.8.8.8", "8.8.8.8", permission=False)
    check_authorised("8.8.8.8", "8.8.8.8", permission=True)


def test_cli_refuses_public_target(capsys):
    assert main(["8.8.8.8", "-p", "53"]) == 3
    assert "REFUSED" in capsys.readouterr().err


def test_cli_scans_localhost_and_saves_json(tmp_path, capsys):
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        out = tmp_path / "scan.json"
        code = main(["127.0.0.1", "-p", str(port), "--json", str(out), "--no-banners", "--no-colour"])
    assert code == 0
    data = json.loads(out.read_text())
    assert data["results"][0]["port"] == port and data["results"][0]["state"] == "open"
    assert f"{port}/tcp" in capsys.readouterr().out


def test_cli_bad_input(capsys):
    assert main(["127.0.0.1", "-p", "99999"]) == 2
    assert main(["no-such-host.invalid"]) == 2
