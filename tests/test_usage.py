#!/usr/bin/env python3
"""
usage(): what the history of each month carries, on the synchronous and the asynchronous client.

Offline: no API key, no network, no tokens. The answer of GET /usage is given by hand.

Usage:  python tests/test_usage.py        (also runs under pytest)
"""
import asyncio
import os
import sys

# Always test the code of this working tree, not a fipsign-sdk that happens to be installed.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from fipsign import PQAuth

try:
    from fipsign import AsyncPQAuth
    import httpx  # noqa: F401
except ImportError:
    AsyncPQAuth = None

KEY = "pqa_" + "a" * 64

ANSWER = {
    "success": True,
    "current": {"month": "2026-12", "freeUsed": 114, "freeRemaining": 1886, "freeLimit": 2000,
                "packRemaining": 0, "totalRemaining": 1886},
    "monthlyHistory": [
        {"month": "2026-11", "tokensUsed": 0, "fromFree": 0, "fromPack": 0},
        {"month": "2026-12", "tokensUsed": 114, "fromFree": 114, "fromPack": 0, "operations": 62},
    ],
    "packs": [],
    "developer": {"email": "dev@example.test"},
    "note": "",
}


def check(result):
    last = result.monthlyHistory[-1]
    assert (last.tokensUsed, last.fromFree, last.fromPack, last.operations) == (114, 114, 0, 62)
    # An answer without the field is still read.
    assert result.monthlyHistory[0].operations == 0


def test_usage_sync():
    pq = PQAuth(KEY)
    pq._request = lambda *args, **kwargs: ANSWER
    check(pq.usage())


def test_usage_async():
    if AsyncPQAuth is None:
        print("SKIP  async: httpx is not installed")
        return

    async def run():
        pq = AsyncPQAuth(KEY)

        async def answer(*args, **kwargs):
            return ANSWER

        pq._request = answer
        check(await pq.usage())

    asyncio.run(run())


if __name__ == "__main__":
    test_usage_sync()
    test_usage_async()
    print("usage(): OK")
