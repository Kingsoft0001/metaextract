import time
import gzip
from functools import wraps
from flask import request, Response
from typing import Dict, Any, Optional

class SimpleTTLCache:
    def __init__(self, ttl_seconds: int = 300, max_items: int = 500):
        self.ttl = ttl_seconds
        self.max_items = max_items
        self.store: Dict[str, Dict[str, Any]] = {}

    def get(self, key: str) -> Optional[Any]:
        if key in self.store:
            item = self.store[key]
            if time.time() - item["timestamp"] < self.ttl:
                return item["value"]
            else:
                del self.store[key]
        return None

    def set(self, key: str, value: Any):
        if len(self.store) >= self.max_items:
            # Evict oldest key
            oldest_key = min(self.store.keys(), key=lambda k: self.store[k]["timestamp"])
            del self.store[oldest_key]

        self.store[key] = {
            "value": value,
            "timestamp": time.time()
        }

# Global Geo & API Cache Instances
geo_cache = SimpleTTLCache(ttl_seconds=3600, max_items=1000)
query_cache = SimpleTTLCache(ttl_seconds=60, max_items=200)

# GZIP COMPRESSION MIDDLEWARE FOR FAST STATIC & JSON DELIVERY
def compress_response_if_supported(response: Response) -> Response:
    if response.direct_passthrough or response.is_streamed:
        return response
    if (
        response.status_code == 200
        and response.content_length
        and response.content_length > 500
        and "gzip" in request.headers.get("Accept-Encoding", "").lower()
        and "Content-Encoding" not in response.headers
    ):
        response.data = gzip.compress(response.data)
        response.headers["Content-Encoding"] = "gzip"
        response.headers["Vary"] = "Accept-Encoding"
        response.headers["Content-Length"] = str(len(response.data))

    # Static File Caching Header (24 hours)
    if request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "public, max-age=86400, immutable"

    return response
