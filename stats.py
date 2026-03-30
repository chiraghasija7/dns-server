"""
DNS Server Statistics Tracker

Tracks query counts, response times, and top queried domains.
"""

import time
from collections import Counter
from dataclasses import dataclass, field


@dataclass
class QueryLog:
    timestamp: float
    client: str
    domain: str
    qtype: str
    source: str      # "local", "cache", "forwarded"
    response_ms: float


class Stats:
    def __init__(self):
        self.start_time = time.time()
        self.total_queries = 0
        self.domain_counts: Counter = Counter()
        self.source_counts: Counter = Counter()  # local vs cache vs forwarded
        self.recent_queries: list[QueryLog] = []
        self.max_recent = 50

    def record(self, client: str, domain: str, qtype: str, source: str, response_ms: float):
        self.total_queries += 1
        self.domain_counts[domain] += 1
        self.source_counts[source] += 1
        log = QueryLog(
            timestamp=time.time(),
            client=client,
            domain=domain,
            qtype=qtype,
            source=source,
            response_ms=response_ms,
        )
        self.recent_queries.append(log)
        if len(self.recent_queries) > self.max_recent:
            self.recent_queries.pop(0)

    def summary(self) -> str:
        uptime = time.time() - self.start_time
        hours, remainder = divmod(int(uptime), 3600)
        minutes, seconds = divmod(remainder, 60)

        lines = [
            "=" * 50,
            "  DNS SERVER STATS",
            "=" * 50,
            f"  Uptime: {hours}h {minutes}m {seconds}s",
            f"  Total queries: {self.total_queries}",
            "",
            "  Response sources:",
        ]
        for source, count in self.source_counts.most_common():
            pct = count / self.total_queries * 100 if self.total_queries else 0
            lines.append(f"    {source:12s}  {count:5d}  ({pct:.1f}%)")

        lines.append("")
        lines.append("  Top 10 domains:")
        for domain, count in self.domain_counts.most_common(10):
            lines.append(f"    {domain:30s}  {count}")

        if self.recent_queries:
            lines.append("")
            lines.append("  Recent queries:")
            for q in self.recent_queries[-10:]:
                ts = time.strftime("%H:%M:%S", time.localtime(q.timestamp))
                lines.append(
                    f"    [{ts}] {q.client:>15s}  {q.domain:30s}  "
                    f"{q.qtype:5s}  {q.source:10s}  {q.response_ms:.1f}ms"
                )

        lines.append("=" * 50)
        return "\n".join(lines)
