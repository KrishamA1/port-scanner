# Port Scanner

**A fast network scanner that finds which "doors" (ports) are open on a computer and identifies the program behind each one. It's built to be safe: it refuses to scan systems on the internet unless you confirm you have permission.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![No dependencies](https://img.shields.io/badge/dependencies-none-2e7d32) [![tests](https://github.com/KrishamA1/port-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/KrishamA1/port-scanner/actions/workflows/tests.yml) ![asyncio](https://img.shields.io/badge/asyncio-concurrent-0e5e54) ![Safe by default](https://img.shields.io/badge/safe-by%20default-c62828)

```
Host: 127.0.0.1
  PORT     STATE     SERVICE        DETAILS
  2121/tcp open      ftp-alt        220 (vsFTPd 3.0.5)
  2222/tcp open      ssh-alt        SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
  3389/tcp closed    rdp
  8080/tcp open      http-proxy     HTTP/1.1 200 OK | Server: Apache/2.4.58 (Ubuntu)
  9200/tcp open      elasticsearch  HTTP/1.1 200 OK | X-elastic-product: Elasticsearch
                                    ⚠ Elasticsearch has leaked many databases when left open

Done in 2.0s: 4 open, 1 closed, 0 filtered.
```
*(A scan of the included practice lab, which runs only on your own computer.)*

---

## Contents
1. [⚠️ Legal and ethical use: read this first](#️-legal-and-ethical-use-read-this-first)
2. [What is this?](#what-is-this)
3. [Why does it matter?](#why-does-it-matter)
4. [Getting started (step by step)](#getting-started-step-by-step)
5. [How to use it](#how-to-use-it)
6. [Understanding the results](#understanding-the-results)
7. [How it works (technical)](#how-it-works-technical)
8. [Project structure](#project-structure)
9. [Running the tests](#running-the-tests)
10. [Limitations and ideas](#limitations-and-ideas)
11. [Glossary](#glossary)

---

## ⚠️ Legal and ethical use: read this first

Scanning computers you don't own, without permission, **can be a criminal offence**: in the UK under the **Computer Misuse Act 1990**, and under similar laws elsewhere. It can also get your internet connection blocked.

This tool is **safe by default**. It only scans these without asking:

| Allowed | Examples |
|---|---|
| **Your own computer** | `127.0.0.1`, `localhost` |
| **Private networks**, such as your home lab | `192.168.x.x`, `10.x.x.x`, `172.16–31.x.x` |
| **The official practice server** | `scanme.nmap.org`, which the Nmap project provides for learning. Please scan it only a few times a day. |

For **any other address** it refuses, and explains why:
```
REFUSED: 8.8.8.8 (8.8.8.8) is on the public internet. Scanning systems without permission can be
illegal (UK Computer Misuse Act 1990). If the owner has given you permission, add --i-have-permission.
```
Only use `--i-have-permission` when the system's owner has **actually given you permission**, for example in a penetration test with a signed scope.

## What is this?

Think of a computer as a building with **65,535 numbered doors**, called **ports**. Each program that talks over the network waits behind its own door:
- websites usually use door **443**
- remote login (SSH) uses **22**
- Windows Remote Desktop uses **3389**

A **port scanner** knocks on the doors and reports:
- 🟢 **Open:** someone answered. A program is listening, and the scanner also asks it what it is.
- ⚪ **Closed:** the computer answered "nobody here".
- 🟡 **Filtered:** no answer at all, so a firewall probably blocked the knock.

## Why does it matter?

- **Attackers** scan first to find a way in. An open database or Remote Desktop port facing the internet is an invitation.
- **Defenders** scan their *own* systems to find doors that should be closed **before** attackers do. This is part of every vulnerability assessment and penetration test.

The scanner also **warns about ports that are often risky**, such as Remote Desktop, SMB file sharing (used by the WannaCry ransomware), Redis, MongoDB and Elasticsearch.

## Getting started (step by step)

You need **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/); on Windows tick **"Add Python to PATH"**). **No extra packages are needed.**

```bash
git clone https://github.com/KrishamA1/port-scanner.git
cd port-scanner
```
(Or click **Code → Download ZIP** on GitHub and unzip it.)

### Try it safely with the practice lab
The lab starts a few **pretend** services (FTP, SSH and two web servers) that listen **only on your own computer**. You need two terminal windows:

**Terminal 1** starts the lab:
```bash
python tools/lab.py
```
**Terminal 2** scans it:
```bash
python -m portscan 127.0.0.1 -p 2121,2222,8080,9200
```
Press `Ctrl + C` in terminal 1 to stop the lab.

## How to use it

```bash
python -m portscan 127.0.0.1                         # the 100 most common ports on your own computer
python -m portscan 192.168.1.1 -p quick              # about 20 important ports on your router
python -m portscan 192.168.1.0/24 -p 22,80,443       # a whole home network (up to 256 addresses)
python -m portscan scanme.nmap.org -p 1-1024         # the official practice server
python -m portscan 127.0.0.1 -p all                  # all 65,535 ports
python -m portscan 127.0.0.1 --json scan.json --csv scan.csv
```

| Option | Default | Meaning |
|---|---|---|
| `-p, --ports` | `top100` | `22,80,443` or `1-1024`; `quick` (~20 key ports), `top100` or `all` |
| `--timeout` | 2.5 s on Windows, 1 s elsewhere | How long to wait for each door |
| `--concurrency` | 200 | How many doors to knock on at the same time |
| `--rate` | no limit | Maximum new connections per second, to be gentle on networks |
| `--no-banners` | off | Only check open or closed; don't ask services what they are |
| `--show-closed` | off | Also list closed and filtered ports |
| `--max-hosts` | 256 | Largest address range allowed in one scan |
| `--json FILE`, `--csv FILE` | | Save the results |
| `--i-have-permission` | off | Confirm you're authorised to scan a public address |

**Exit codes:**
- `0`: scan finished
- `2`: bad input
- `3`: target refused (no permission)

## Understanding the results

- **Open + a warning (⚠):** check that this service is really meant to be reachable. On your own PC it's normal to see Windows ports such as **135 (RPC)** and **445 (SMB)**. They only become dangerous if they can be reached **from the internet**.
- **The DETAILS column** shows what the service said about itself: its **banner**, such as `SSH-2.0-OpenSSH_9.6p1` or `Server: Apache/2.4.58`. Version numbers help you find out whether software is out of date.
- **Filtered** usually means a firewall is doing its job.

## How it works (technical)

**1. TCP connect scan.** For each port it opens a normal TCP connection with `asyncio.open_connection`:
- accepted → **open**
- `ConnectionRefusedError` (on Windows also `WinError 1225` / `10061`) → **closed**
- timeout or no route → **filtered**

This "full connect" method needs no administrator rights, unlike the raw "SYN scan" used by Nmap.

**2. Concurrency.** `asyncio` lets hundreds of connections wait at once. An `asyncio.Semaphore` caps how many run in parallel, and an optional `RateLimiter` spaces out new connections. Scanning 100 ports takes about 2 seconds instead of minutes.

**3. Banner grabbing.** For open ports it reconnects and listens:
- Services that **speak first**, such as SSH, FTP and SMTP, give their banner straight away.
- On **web ports** it sends a polite `HEAD / HTTP/1.0` request and reads the status line plus headers that name the product (`Server`, `X-Powered-By`).
- On **TLS ports** such as 443 it does the same inside an encrypted connection. The certificate isn't verified, because the aim is only to identify the service, not to trust it.

Banners are cleaned of control characters before printing, so a hostile server can't inject escape codes into your terminal.

**4. Windows detail.** When a port is closed, Windows **retries the connection for about 2 seconds** before reporting the refusal (measured on Windows 11: 2.01 s). That's why the default timeout on Windows is 2.5 s, so closed ports aren't wrongly reported as filtered. Ports are scanned in parallel, so this hardly slows a scan down.

**5. Authorisation guard (`portscan/targets.py`).**
- Every target is resolved to an IP address first.
- Loopback, private and link-local addresses, and `scanme.nmap.org` by name, are allowed. Everything else needs `--i-have-permission`.
- Address ranges are capped at 256 hosts by default, to prevent accidental huge scans.

## Project structure
```
port-scanner/
├── portscan/
│   ├── scanner.py     Async connect scan, banner grabbing, rate limiting
│   ├── targets.py     Host, IP and range parsing; authorisation guard
│   ├── ports.py       Port presets, service names, risky-port notes
│   └── cli.py         Command-line interface and output
├── tools/lab.py       Safe practice target on 127.0.0.1
├── docs/              Example JSON and CSV output
└── tests/             27 automated tests
```

## Running the tests
```bash
pip install pytest
python -m pytest -v
```
The tests start tiny servers on `127.0.0.1` and check:
- open, closed and filtered detection
- SSH and HTTP banner reading
- that terminal control characters are stripped
- the rate limiter and the concurrency cap
- port and range parsing
- that **public targets are refused without permission**, while local, private and practice targets are allowed

The tests never touch any machine except your own.

## Limitations and ideas
- **TCP only.** UDP services such as DNS and SNMP need a different technique.
- A connect scan is easy for the target to notice and log. That's intended: this is a defender's tool.
- Service names come from the port number plus the banner. It doesn't fingerprint versions the way Nmap's `-sV` does.
- **Ideas:** UDP scanning, comparing scans over time ("what's newly open?"), looking up known vulnerabilities (CVEs) for detected versions, and HTML reports.

## Glossary
| Term | Meaning |
|---|---|
| **Port** | A numbered "door" (1–65535) that a network program listens on |
| **TCP** | The connection-based protocol most services use |
| **Banner** | The greeting a service sends, often including its name and version |
| **Firewall** | A filter that blocks unwanted network traffic. It's why ports show as *filtered*. |
| **asyncio** | Python's way of running many network operations at the same time |
| **Penetration test** | An *authorised*, simulated attack to find weaknesses before criminals do |
| **Computer Misuse Act 1990** | The UK law that makes unauthorised access to computers a crime |
| **SMB / RDP / SSH** | Windows file sharing / Windows Remote Desktop / secure remote login |

---
Built by [Krisham Rai](https://github.com/KrishamA1), MSc Advanced Cybersecurity, Cardiff Metropolitan University. **Use responsibly, and only on systems you're authorised to test.**
