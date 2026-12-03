"""The shared async HTTP client must never cross event loops."""
from __future__ import annotations

import asyncio
import threading

from django.test import SimpleTestCase

from scanner import async_verifier


class AsyncClientPerLoopTests(SimpleTestCase):
    def test_same_loop_reuses_client(self):
        async def twice():
            return await async_verifier.get_async_client(), await async_verifier.get_async_client()

        a, b = asyncio.run(twice())
        self.assertIs(a, b)

    def test_each_loop_gets_its_own_client(self):
        clients = []

        def worker():
            loop = asyncio.new_event_loop()
            try:
                clients.append(loop.run_until_complete(async_verifier.get_async_client()))
            finally:
                loop.close()

        first = threading.Thread(target=worker)
        first.start()
        first.join()
        second = threading.Thread(target=worker)
        second.start()
        second.join()
        self.assertIsNot(clients[0], clients[1])
