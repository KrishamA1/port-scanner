"""Port lists and well-known service names."""

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 2121: "ftp-alt", 2222: "ssh-alt", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 69: "tftp",
    80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 514: "syslog", 515: "printer", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
    636: "ldaps", 873: "rsync", 902: "vmware", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 3000: "dev-http", 3128: "squid-proxy", 3306: "mysql", 3389: "rdp", 4443: "https-alt",
    5000: "dev-http", 5060: "sip", 5222: "xmpp", 5353: "mdns", 5432: "postgresql", 5601: "kibana",
    5672: "amqp", 5900: "vnc", 5985: "winrm", 5986: "winrm-https", 6379: "redis", 6443: "kubernetes",
    6667: "irc", 7001: "weblogic", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt", 9100: "jetdirect",
    9200: "elasticsearch", 9418: "git", 10000: "webmin", 11211: "memcached", 27017: "mongodb",
}

# Ports that are risky when reachable from the internet, with a short explanation.
RISKY = {
    21: "FTP sends passwords unencrypted",
    23: "Telnet sends everything, including passwords, unencrypted",
    135: "Windows RPC should never face the internet",
    139: "NetBIOS file sharing should never face the internet",
    445: "SMB (Windows file sharing) was used by WannaCry; never expose it",
    1433: "Database ports should not be reachable directly",
    2375: "Docker API without TLS gives full control of the host",
    3306: "Database ports should not be reachable directly",
    3389: "Remote Desktop is a top target for brute force and ransomware",
    5432: "Database ports should not be reachable directly",
    5900: "VNC is often left with weak or no passwords",
    6379: "Redis often has no password by default",
    9200: "Elasticsearch has leaked many databases when left open",
    11211: "Memcached is abused for DDoS amplification",
    27017: "MongoDB has leaked many databases when left open",
}

HTTP_PORTS = {80, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 10000}
TLS_PORTS = {443, 465, 636, 993, 995, 4443, 5986, 6443, 8443}

# The 100 most commonly open TCP ports (based on nmap's frequency data).
TOP_100 = [7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144,
           179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990,
           993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
           2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
           5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999,
           10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157]

QUICK = sorted({21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432,
                5900, 6379, 8080, 8443, 27017})


def parse_ports(spec):
    """'22,80,443', '1-1024', 'top100', 'quick' or 'all' -> sorted list of ports."""
    spec = spec.strip().lower()
    if spec == "top100":
        return sorted(TOP_100)
    if spec == "quick":
        return list(QUICK)
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"ports must be between 1 and 65535 (got {bad[0]})")
    return sorted(ports)


def service_name(port):
    return SERVICES.get(port, "unknown")
