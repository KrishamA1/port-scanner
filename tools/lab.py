"""A safe practice target: fake services running only on this computer.

Terminal 1:  python tools/lab.py
Terminal 2:  python -m portscan 127.0.0.1 -p 2121,2222,8080,9200

The services only pretend: they send a realistic greeting and then hang up.
Nothing can log in, and they listen on 127.0.0.1 only, so no other computer
can reach them.
"""

import asyncio

GREETINGS = {
    2121: b"220 (vsFTPd 3.0.5)\r\n",
    2222: b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n",
}
HTTP = {
    8080: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\nContent-Length: 0\r\n\r\n",
    9200: b"HTTP/1.1 200 OK\r\nX-elastic-product: Elasticsearch\r\nContent-Length: 0\r\n\r\n",
}


def greeter(data):
    async def handle(reader, writer):
        writer.write(data)
        await writer.drain()
        writer.close()
    return handle


def web(data):
    async def handle(reader, writer):
        try:
            await asyncio.wait_for(reader.read(1024), 2)
        except asyncio.TimeoutError:
            pass
        writer.write(data)
        await writer.drain()
        writer.close()
    return handle


async def main():
    servers = []
    for port, data in GREETINGS.items():
        servers.append(await asyncio.start_server(greeter(data), "127.0.0.1", port))
    for port, data in HTTP.items():
        servers.append(await asyncio.start_server(web(data), "127.0.0.1", port))
    ports = ",".join(str(p) for p in [*GREETINGS, *HTTP])
    print(f"Practice lab running on 127.0.0.1 ports {ports}. Press Ctrl+C to stop.")
    print(f"In another terminal run:  python -m portscan 127.0.0.1 -p {ports}")
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nLab stopped.")
    except OSError as exc:
        print(f"Could not start the lab (is a port already in use?): {exc}")
