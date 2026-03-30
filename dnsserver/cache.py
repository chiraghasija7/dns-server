"""
DNS Cache with TTL expiration.

When we forward a query upstream, we cache the response so subsequent
queries for the same domain are instant — no network round-trip needed.

Each cached entry expires based on the TTL (Time To Live) from the
original DNS response.
"""

import time
from dataclasses import dataclass
from dnsserver.packet import DNSPacket


@dataclass
class CacheEntry:
    response_data: bytes    # Raw response bytes
    expires_at: float       # Unix timestamp when this entry expires
    domain: str             # For display purposes
    rtype: int


class DNSCache:
    def __init__(self, max_entries: int = 10_000):
        # Using OrderedDict for LRU eviction — most recently accessed
        # entries move to the end, oldest entries are at the front.
        self._cache: dict[tuple[str, int], CacheEntry] = {}
        self.max_entries = max_entries
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def _evict_expired(self):
        """Remove all expired entries (lazy cleanup)."""
        now = time.time()
        expired = [k for k, v in self._cache.items() if now > v.expires_at]
        for k in expired:
            del self._cache[k]

    def _evict_oldest(self):
        """Remove the oldest entry when cache is full (LRU eviction)."""
        if not self._cache:
            return
        # Find the entry closest to expiration (most stale)
        oldest_key = min(self._cache, key=lambda k: self._cache[k].expires_at)
        del self._cache[oldest_key]
        self.evictions += 1

    def get(self, domain: str, qtype: int) -> bytes | None:
        """Look up a cached response. Returns None if not found or expired."""
        key = (domain.lower(), qtype)
        entry = self._cache.get(key)

        if entry is None:
            self.misses += 1
            return None

        if time.time() > entry.expires_at:
            # Expired — remove it
            del self._cache[key]
            self.misses += 1
            return None

        self.hits += 1
        remaining = int(entry.expires_at - time.time())
        print(f"  [CACHE HIT] {domain} (expires in {remaining}s)")
        return entry.response_data

    def put(self, domain: str, qtype: int, response_data: bytes):
        """Cache a DNS response, using the minimum TTL from the answer records."""
        try:
            packet = DNSPacket.from_bytes(response_data)
        except Exception:
            return

        if not packet.answers:
            return

        # Use the minimum TTL from all answer records
        min_ttl = min(record.ttl for record in packet.answers)
        if min_ttl <= 0:
            return

        key = (domain.lower(), qtype)

        # Evict if at capacity (and this is a new key)
        if key not in self._cache and len(self._cache) >= self.max_entries:
            self._evict_expired()           # First try removing expired entries
            if len(self._cache) >= self.max_entries:
                self._evict_oldest()        # Still full? Remove the most stale

        self._cache[key] = CacheEntry(
            response_data=response_data,
            expires_at=time.time() + min_ttl,
            domain=domain,
            rtype=qtype,
        )
        print(f"  [CACHED] {domain} for {min_ttl}s ({self.size}/{self.max_entries})")

    def clear(self):
        self._cache.clear()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    @property
    def size(self) -> int:
        return len(self._cache)

    def stats(self) -> str:
        total = self.hits + self.misses
        hit_rate = (self.hits / total * 100) if total > 0 else 0
        return (
            f"Cache stats: {self.size}/{self.max_entries} entries, "
            f"{self.hits} hits / {self.misses} misses "
            f"({hit_rate:.1f}% hit rate), {self.evictions} evictions"
        )
