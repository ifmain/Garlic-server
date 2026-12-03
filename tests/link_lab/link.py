"""Loopback-only TCP link with reproducible delay, stalls and connection failure."""
import asyncio
import random


class Link:
    def __init__(self, name, target, seed):
        self.name = name
        self.target = target
        self.rng = random.Random(seed)
        self.live = {}
        self.accepted = 0
        self.dropped = 0
        self.delay = (0, 0)
        self.stall_until = 0.0
        self.block_until = 0.0
        self.bytes = 0

    async def open(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    def sever(self, fraction=1.0, outage=0.0):
        self.block_until = asyncio.get_running_loop().time() + outage
        streams = list(self.live.values())
        count = round(len(streams) * fraction)
        for writers in self.rng.sample(streams, count):
            for writer in writers:
                writer.transport.abort()
            self.dropped += 1
        return count

    async def handle(self, reader, writer):
        self.accepted += 1
        channel = self.accepted
        rng = random.Random(self.rng.getrandbits(64))
        writers = [writer]
        tasks = []
        try:
            if asyncio.get_running_loop().time() < self.block_until:
                return
            upstream, onward = await asyncio.open_connection("127.0.0.1", self.target)
            writers.append(onward)
            self.live[channel] = writers
            async def pipe(source, dest):
                while data := await source.read(65536):
                    lag = max(0, self.stall_until - asyncio.get_running_loop().time())
                    lag += rng.uniform(*self.delay)
                    if lag:
                        await asyncio.sleep(lag)
                    dest.write(data)
                    await dest.drain()
                    self.bytes += len(data)
                if dest.can_write_eof():
                    dest.write_eof()
            tasks = [asyncio.create_task(pipe(reader,onward)), asyncio.create_task(pipe(upstream,writer))]
            await asyncio.gather(*tasks)
        except (ConnectionError,OSError,asyncio.CancelledError):
            pass
        finally:
            self.live.pop(channel,None)
            for task in tasks:
                task.cancel()
            for item in writers:
                item.close()
            await asyncio.gather(*(item.wait_closed() for item in writers),return_exceptions=True)

    async def close(self):
        self.server.close()
        self.sever()
        await self.server.wait_closed()
