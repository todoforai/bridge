"""Opt-in integration test: python3 test/adb_recovery.py PORT (a live phone relay).
Break only our disposable proxy, never the existing phone transport.
"""
import asyncio as a
import json, os, sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

async def test():
    changes = a.Queue()
    sockets = set()
    removed = False
    fail_first = True
    async def proxy(reader, writer):
        remote, upstream = await a.open_connection('127.0.0.1', int(sys.argv[1]))
        sockets.add(writer)
        async def copy(src, dst):
            try:
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
            finally:
                dst.close()
        await a.gather(copy(reader, upstream), copy(remote, writer), return_exceptions=True)
        sockets.discard(writer)
    async def daemon(reader, writer):
        nonlocal removed, fail_first
        req = await reader.readuntil(b'\r\n\r\n')
        args = parse_qs(urlsplit(req.decode().split()[1]).query)
        state = args['port'][0]
        if 'forget' in args: removed = True
        if state != 'connect':
            print(state, flush=True)
            changes.put_nowait(state)
        if state == 'reconnecting' and fail_first:
            fail_first = False
            writer.write(b'HTTP/1.0 503 Unavailable\r\n\r\nnetwork down')
            writer.close()
            return
        body = json.dumps({'port': 0 if removed and state != 'connect' else port})
        writer.write(('HTTP/1.0 200 OK\r\n\r\n'+body).encode())
        writer.close()
    listener = await a.start_server(proxy, '127.0.0.1', 0)
    port = listener.sockets[0].getsockname()[1]
    srv = await a.start_server(daemon, '127.0.0.1', 0)
    serial = f'127.0.0.1:{port}'
    async def adb(*args):
        p = await a.create_subprocess_exec('build/todoforai-bridge','__adb',*args,stdout=a.subprocess.PIPE,
            env=dict(os.environ, TODOFORAI_CDP_LOCAL_PORT=str(srv.sockets[0].getsockname()[1]), PATH='/usr/bin:/bin'))
        out = (await p.communicate())[0].decode().strip()
        assert p.returncode == 0, (args, out)
        return out
    async with listener, srv:
        try:
            await adb('connect','RecoveryTest')
            assert await changes.get() == 'connected'
            for w in list(sockets): w.close()
            assert await changes.get() == 'reconnecting'
            # First attempt failed. Inject two simultaneous network hints during
            # the five-second backoff. Only the existing watcher should retry.
            wake = Path.home() / '.todoforai' / 'adb' / f'{port}.wake'
            start = a.get_running_loop().time()
            fd = os.open(wake, os.O_WRONLY | os.O_NONBLOCK)
            os.write(fd, b'ww')
            os.close(fd)
            assert await a.wait_for(changes.get(), 2) == 'reconnecting'
            print('wake latency (ms)', round((a.get_running_loop().time() - start) * 1000))
            result = await a.gather(adb('-s',serial,'shell','id -u'), adb('-s',serial,'shell','echo ready'), adb('connect','RecoveryTest'))
            assert result[:2] == ['2000', 'ready'], result
            assert await changes.get() == 'connected'
            assert changes.empty()
            print('PASS',result)
        finally:
            await adb('disconnect','RecoveryTest')

a.run(a.wait_for(test(), 30))
