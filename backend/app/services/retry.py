"""Async exponential-backoff retry helper for transient provider/schema errors."""

import asyncio
from collections.abc import Awaitable, Callable
import random
from typing import TypeVar

T = TypeVar("T")


async def with_retries(
    fn: Callable[[], Awaitable[T]],
    *,
    retries: int,
    base_delay: float,
    retry_on: tuple[type[BaseException], ...],
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    jitter: Callable[[], float] = random.random,
) -> tuple[T, int]:
    """Execute `fn` up to `retries` attempts with jittered exponential backoff.

    `retries` sets the maximum total number of attempts (clamped to >= 1).
    Returns `(result, attempts_used)`. Re-raises the final matching error when
    attempts are exhausted without sleeping after the last failure.
    """
    max_attempts = max(1, retries)
    for attempt in range(max_attempts):
        try:
            result = await fn()
            return result, attempt + 1
        except retry_on:
            if attempt + 1 >= max_attempts:
                raise
            delay = max(0.0, base_delay) * (2**attempt) * (0.5 + jitter() / 2.0)
            await sleep(delay)
    raise RuntimeError("unreachable retry loop exit")
