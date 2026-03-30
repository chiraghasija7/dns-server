"""
Tiered Cache — simulates Cloudflare-scale DNS caching.

Architecture:
  Edge PoP (small, per-city)
    → Super PoP (large, per-region)
      → Origin (recursive resolver, walks the DNS tree)

Each tier only stores what's popular at that level.
Cache misses "bubble up" to the next tier.
"""

import time
from dataclasses import dataclass


@dataclass
class CacheEntry:
    value: str          # The resolved IP
    expires_at: float
    domain: str


class TieredCache:
    """A single cache tier (instantiate one per PoP)."""

    def __init__(self, name: str, max_entries: int, parent: "TieredCache | None" = None):
        self.name = name
        self.max_entries = max_entries
        self.parent = parent  # Next tier to check on miss
        self._cache: dict[str, CacheEntry] = {}
        self.hits = 0
        self.misses = 0

    def get(self, domain: str) -> tuple[str | None, str]:
        """
        Look up a domain. Returns (value, source_tier).
        On miss, automatically checks parent tiers.
        """
        key = domain.lower()
        entry = self._cache.get(key)

        if entry and time.time() <= entry.expires_at:
            self.hits += 1
            return entry.value, self.name

        # Miss at this tier
        if entry:
            del self._cache[key]
        self.misses += 1

        # Check parent tier
        if self.parent:
            value, source = self.parent.get(domain)
            if value:
                # Cache it locally for next time (write-through on miss)
                self._store(domain, value, ttl=300)
                return value, source

        return None, ""

    def _store(self, domain: str, value: str, ttl: int):
        key = domain.lower()
        if len(self._cache) >= self.max_entries and key not in self._cache:
            # Evict the entry closest to expiration
            oldest = min(self._cache, key=lambda k: self._cache[k].expires_at)
            del self._cache[oldest]
        self._cache[key] = CacheEntry(
            value=value, expires_at=time.time() + ttl, domain=domain,
        )

    def put(self, domain: str, value: str, ttl: int = 300):
        """Store at this tier AND propagate to parent (write-through)."""
        self._store(domain, value, ttl)
        if self.parent:
            self.parent.put(domain, value, ttl)

    @property
    def size(self) -> int:
        return len(self._cache)

    def stats(self) -> str:
        total = self.hits + self.misses
        rate = (self.hits / total * 100) if total > 0 else 0
        return (
            f"  {self.name:25s}  {self.size:6d}/{self.max_entries:<6d}  "
            f"hits={self.hits:5d}  misses={self.misses:5d}  rate={rate:5.1f}%"
        )


# =============================================================================
# SIMULATION: See how tiered caching works at scale
# =============================================================================

if __name__ == "__main__":
    import random

    # Build the tier hierarchy
    # Origin is the recursive resolver (unlimited, always resolves)
    # Super PoP has a large cache (regional)
    # Edge PoPs have small caches (per-city)

    print("=" * 70)
    print("  TIERED CACHE SIMULATION")
    print("  Simulating 10,000 DNS queries across 3 Edge PoPs")
    print("=" * 70)

    # Tier 1: Super PoP (e.g., Singapore — backs all of South Asia)
    super_pop = TieredCache("Super-PoP-Singapore", max_entries=50_000)

    # Tier 2: Edge PoPs (city-level, small caches)
    mumbai = TieredCache("Edge-Mumbai", max_entries=1_000, parent=super_pop)
    delhi = TieredCache("Edge-Delhi", max_entries=1_000, parent=super_pop)
    bangalore = TieredCache("Edge-Bangalore", max_entries=1_000, parent=super_pop)

    edges = [mumbai, delhi, bangalore]

    # Simulate domain popularity with Zipf distribution
    # (a few domains are VERY popular, long tail of rare ones)
    all_domains = [f"domain-{i}.com" for i in range(5000)]

    # Pre-resolve: simulate origin resolution for cache misses
    # In reality, this would be recursive resolution
    origin_lookups = [0]

    def simulate_query(edge: TieredCache, domain: str):
        value, source = edge.get(domain)
        if value:
            return source
        # Full miss — origin must resolve (recursive resolution)
        origin_lookups[0] += 1
        ip = f"10.{hash(domain) % 256}.{(hash(domain) >> 8) % 256}.{(hash(domain) >> 16) % 256}"
        edge.put(domain, ip, ttl=300)
        return "Origin-Resolver"

    # Run 10,000 queries with realistic patterns
    print("\nRunning simulation...\n")
    source_counts = {}

    for i in range(10_000):
        # Pick an edge PoP (weighted: Mumbai gets more traffic)
        edge = random.choices(edges, weights=[50, 30, 20])[0]

        # Pick a domain (Zipf-like: popular domains queried way more often)
        # Index 0-9 are super popular, 10-99 are moderately popular, etc.
        r = random.random()
        if r < 0.4:
            idx = random.randint(0, 9)        # Top 10 domains: 40% of traffic
        elif r < 0.7:
            idx = random.randint(10, 99)       # Top 100: 30% of traffic
        elif r < 0.9:
            idx = random.randint(100, 999)     # Top 1000: 20% of traffic
        else:
            idx = random.randint(1000, 4999)   # Long tail: 10% of traffic

        domain = all_domains[idx]
        source = simulate_query(edge, domain)
        source_counts[source] = source_counts.get(source, 0) + 1

    # Print results
    print("Where queries were served from:")
    print("-" * 50)
    for source, count in sorted(source_counts.items(), key=lambda x: -x[1]):
        pct = count / 10_000 * 100
        bar = "█" * int(pct / 2)
        print(f"  {source:25s}  {count:5d}  ({pct:5.1f}%)  {bar}")

    print(f"\n  Origin recursive lookups: {origin_lookups[0]}")
    print(f"  (This is how many times we'd actually hit the DNS tree)")

    print("\nPer-tier stats:")
    print("-" * 70)
    print(f"  {'Tier':<25s}  {'Size':>13s}  {'Hits':>9s}  {'Misses':>10s}  {'Rate':>8s}")
    print("-" * 70)
    for edge in edges:
        print(edge.stats())
    print(super_pop.stats())
    print("-" * 70)

    total_queries = 10_000
    total_from_cache = total_queries - origin_lookups[0]
    print(f"\n  TOTAL: {total_from_cache}/{total_queries} queries served from cache "
          f"({total_from_cache/total_queries*100:.1f}%)")
    print(f"  Only {origin_lookups[0]} queries needed full recursive resolution")
    print(f"\n  This is why Cloudflare can handle 40M+ queries/sec —")
    print(f"  most queries never leave the edge PoP!")
