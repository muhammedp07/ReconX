"""
HTTP client helpers for ReconX.
"""

import aiohttp


def make_connector() -> aiohttp.TCPConnector:
    """Create a TCPConnector using ThreadedResolver to avoid aiodns failures on Windows."""
    return aiohttp.TCPConnector(resolver=aiohttp.ThreadedResolver())
