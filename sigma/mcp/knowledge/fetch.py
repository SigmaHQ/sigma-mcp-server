"""Download remote documents once and keep them in a cache."""

from __future__ import annotations

import asyncio

import httpx

_inflight_fetches: dict[str, asyncio.Task[str]] = {}
"""Running downloads by URL; an entry is removed once its download ends."""


async def _download_into(cache: dict[str, str], key: str, url: str) -> str:
    """Download *url*, store the response text in ``cache[key]`` and return it."""
    async with httpx.AsyncClient(follow_redirects=True, timeout=30) as client:
        response = await client.get(url)
        response.raise_for_status()
        cache[key] = response.text
        return response.text


async def fetch_cached(cache: dict[str, str], key: str, url: str) -> str:
    """Return ``cache[key]``, downloading *url* into it on a cache miss.

    Concurrent callers that miss the cache while a download of *url* is
    running wait for that download instead of starting another one.  The
    cache is filled before the download task completes, so a caller always
    finds either the cached value or the running download.  A failed
    download is not cached, so a later call retries.
    """
    if key in cache:
        return cache[key]
    task = _inflight_fetches.get(url)
    if task is None:
        task = asyncio.ensure_future(_download_into(cache, key, url))
        _inflight_fetches[url] = task
        task.add_done_callback(lambda _: _inflight_fetches.pop(url, None))
    # shield: a cancelled caller must not cancel the download for the others
    return await asyncio.shield(task)
