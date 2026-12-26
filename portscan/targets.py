"""Target parsing and the authorisation guard.

In the UK, scanning computers without permission can be an offence under
the Computer Misuse Act 1990 (other countries have similar laws). So this
tool only scans these without asking:

  * this computer (127.0.0.1, ::1, localhost)
  * private networks (10.x, 172.16-31.x, 192.168.x, fd00::/8), such as a home lab
  * scanme.nmap.org, which the Nmap project provides for practice

Anything else needs --i-have-permission, which you should only use when the
owner of the system has given you permission.
"""

import ipaddress
import socket

PRACTICE_HOSTS = {"scanme.nmap.org"}
MAX_HOSTS_DEFAULT = 256


class TargetError(Exception):
    pass


class NotAuthorised(TargetError):
    pass


def is_safe_address(ip):
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private or addr.is_link_local


def expand(target, max_hosts=MAX_HOSTS_DEFAULT):
    """Return a list of (label, ip) for a host name, an IP address or a CIDR range."""
    target = target.strip()
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            raise TargetError(f"not a valid network range: {target} ({exc})")
        hosts = list(net.hosts()) or [net.network_address]
        if len(hosts) > max_hosts:
            raise TargetError(f"{target} contains {len(hosts):,} addresses; the limit is {max_hosts} "
                              "(raise it with --max-hosts)")
        return [(str(h), str(h)) for h in hosts]
    try:
        return [(target, str(ipaddress.ip_address(target)))]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise TargetError(f"cannot resolve host name: {target}")
    ips = sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))  # prefer IPv4
    return [(target, ips[0])]


def check_authorised(label, ip, permission):
    if permission or label.lower() in PRACTICE_HOSTS or is_safe_address(ip):
        return
    raise NotAuthorised(
        f"{label} ({ip}) is on the public internet. Scanning systems without permission can be illegal "
        "(UK Computer Misuse Act 1990). If the owner has given you permission, add --i-have-permission. "
        "To practise, scan your own machine (127.0.0.1) or scanme.nmap.org.")
