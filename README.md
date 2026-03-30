# DNS Server

A DNS server built from scratch in Python — parsing raw bytes, handling the full protocol, with caching, ad-blocking, and recursive resolution.

## Features

- **DNS protocol parser** — encodes/decodes headers, questions, and resource records at the byte level
- **Local zone records** — serve custom domains (e.g., `myapp.local → 10.0.0.1`)
- **Forwarding** — queries not in the local zone are forwarded to upstream DNS (8.8.8.8)
- **Caching** — TTL-aware cache with LRU eviction (configurable max entries)
- **Ad blocking** — block domains via blocklist with exact and wildcard matching
- **Recursive resolver** — walks the DNS tree from root servers, like Cloudflare/Google DNS does internally
- **Tiered cache simulation** — demonstrates how large-scale DNS (Cloudflare, Google) distributes cache across edge/super PoPs
- **Query stats** — tracks hits, misses, response sources, and top domains

## Quick Start

```bash
# Start the DNS server (listens on 127.0.0.1:2053)
python3 -m dnsserver.server

# Test it
dig @127.0.0.1 -p 2053 hello.local    # Local zone record
dig @127.0.0.1 -p 2053 google.com     # Forwarded + cached
dig @127.0.0.1 -p 2053 blocked.test   # Blocked → 0.0.0.0
```

## Project Structure

```
dns-server/
├── dnsserver/              # Core DNS package
│   ├── __init__.py         # Package exports
│   ├── packet.py           # DNS protocol: header, question, record parsing & building
│   ├── server.py           # Main server — local zones, caching, blocking, forwarding
│   ├── resolver.py         # Recursive resolver — walks root → TLD → authoritative
│   ├── cache.py            # TTL-aware response cache with LRU eviction
│   ├── blocklist.py        # Domain blocking (exact + wildcard matching)
│   ├── stats.py            # Query statistics tracker
│   └── tiered_cache.py     # Simulation of Cloudflare-scale tiered caching
├── config/
│   └── blocklist.txt       # Configurable block rules (ads, trackers, malware)
├── examples/
│   └── parse_demo.py       # Demo: send a raw DNS query and parse the response
└── README.md
```

## How It Works

```
Client query (dig, browser, etc.)
        │
        ▼
   ┌─────────┐
   │ Blocked? │──yes──▶ Return 0.0.0.0
   └────┬─────┘
        │ no
        ▼
   ┌──────────┐
   │ Local     │──yes──▶ Return from zone (authoritative)
   │ zone?     │
   └────┬──────┘
        │ no
        ▼
   ┌──────────┐
   │ Cached?   │──yes──▶ Return cached response
   └────┬──────┘
        │ no
        ▼
   ┌──────────────┐
   │ Forward to    │──▶ Cache response, then return
   │ 8.8.8.8:53   │
   └──────────────┘
```

## Recursive Resolution Demo

```bash
# Watch the resolver walk the DNS tree (root → TLD → authoritative)
python3 -m dnsserver.resolver google.com github.com
```

## Requirements

- Python 3.10+
- No external dependencies
