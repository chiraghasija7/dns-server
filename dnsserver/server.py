"""
DNS Server — A working DNS server with:
  1. Local zone records (our own domains)
  2. Caching of forwarded responses (with TTL expiration)
  3. Forwarding to upstream DNS for everything else

How it works:
  - Listens on UDP port 2053
  - When a query arrives, checks our local zone first
  - If we have the record, respond directly (authoritative!)
  - If not, check the cache for a previous response
  - If not cached, forward the query to 8.8.8.8 and cache + relay the response
"""

import socket
import struct
import time
from dnsserver.blocklist import BlockList
from dnsserver.cache import DNSCache
from dnsserver.stats import Stats
from dnsserver.packet import (
    DNSPacket, DNSHeader, DNSQuestion, DNSRecord,
    QType, QClass, RCode, encode_name,
)


# =============================================================================
# ZONE FILE — Our local DNS records
#
# In production DNS, these would be loaded from zone files.
# We define them in Python for clarity.
# =============================================================================

ZONE_RECORDS: dict[tuple[str, int], list[DNSRecord]] = {}


def add_record(domain: str, rtype: int, rdata: bytes, ttl: int = 300):
    """Add a record to our local zone."""
    key = (domain.lower(), rtype)
    record = DNSRecord(name=domain, rtype=rtype, rclass=QClass.IN, ttl=ttl, rdata=rdata)
    ZONE_RECORDS.setdefault(key, []).append(record)


def ip_to_bytes(ip: str) -> bytes:
    """Convert "192.168.1.1" -> b'\xc0\xa8\x01\x01'"""
    return bytes(int(octet) for octet in ip.split("."))


def load_zone():
    """Load our local DNS zone with some example records."""
    # Load blocklist
    import os
    config_path = os.path.join(os.path.dirname(__file__), "..", "config", "blocklist.txt")
    blocklist.load_from_file(config_path)
    print(f"Block list: {blocklist}\n")

    # Our custom domains — this is what makes it YOUR DNS server!
    add_record("hello.local", QType.A, ip_to_bytes("127.0.0.1"))
    add_record("myapp.local", QType.A, ip_to_bytes("10.0.0.1"))
    add_record("db.myapp.local", QType.A, ip_to_bytes("10.0.0.2"))
    add_record("api.myapp.local", QType.A, ip_to_bytes("10.0.0.3"))
    add_record("blog.test", QType.A, ip_to_bytes("192.168.1.100"))

    # You can even override real domains (useful for dev/testing)
    add_record("dev.example.com", QType.A, ip_to_bytes("127.0.0.1"))

    print("Zone loaded with records:")
    for (domain, rtype), records in ZONE_RECORDS.items():
        type_name = QType(rtype).name if rtype in QType._value2member_map_ else str(rtype)
        for r in records:
            print(f"  {domain}  {type_name}  ->  {r.rdata_str}")
    print()


# =============================================================================
# QUERY HANDLING
# =============================================================================

UPSTREAM_DNS = "8.8.8.8"
UPSTREAM_PORT = 53

# Global cache, stats, and blocklist instances
dns_cache = DNSCache()
server_stats = Stats()
blocklist = BlockList()


def lookup_local(name: str, qtype: int) -> list[DNSRecord] | None:
    """Check if we have local records for this query."""
    key = (name.lower(), qtype)
    return ZONE_RECORDS.get(key)


def forward_query(query_data: bytes) -> bytes | None:
    """Forward a query to upstream DNS (8.8.8.8) and return the response."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.sendto(query_data, (UPSTREAM_DNS, UPSTREAM_PORT))
        response, _ = sock.recvfrom(4096)
        sock.close()
        return response
    except socket.timeout:
        print("  [!] Upstream DNS timeout")
        return None


def handle_query(data: bytes, client_addr: tuple) -> bytes:
    """Process an incoming DNS query and build a response."""
    start = time.time()
    request = DNSPacket.from_bytes(data)
    question = request.questions[0] if request.questions else None

    qname = question.name if question else "?"
    qtype = question.qtype if question else 0
    type_name = QType(qtype).name if qtype in QType._value2member_map_ else str(qtype)

    print(f"  [{client_addr[0]}:{client_addr[1]}] Query: {qname} ({type_name})")

    # Check blocklist first — return 0.0.0.0 for blocked domains
    if question and blocklist.is_blocked(qname):
        print(f"  -> BLOCKED: {qname}")
        elapsed_ms = (time.time() - start) * 1000
        server_stats.record(client_addr[0], qname, type_name, "blocked", elapsed_ms)
        response = DNSPacket(
            header=DNSHeader(
                id=request.header.id,
                qr=1,
                aa=1,
                rd=request.header.rd,
                ra=1,
                rcode=RCode.NOERROR,
                qdcount=1,
                ancount=1,
            ),
            questions=request.questions,
            answers=[DNSRecord(
                name=qname, rtype=QType.A, rclass=QClass.IN,
                ttl=300, rdata=b"\x00\x00\x00\x00",  # 0.0.0.0
            )],
        )
        return response.to_bytes()

    # Check local zone first
    local_records = lookup_local(qname, qtype) if question else None

    if local_records:
        # We have local records — build an authoritative response!
        print(f"  -> LOCAL: {', '.join(r.rdata_str for r in local_records)}")
        elapsed_ms = (time.time() - start) * 1000
        server_stats.record(client_addr[0], qname, type_name, "local", elapsed_ms)
        response = DNSPacket(
            header=DNSHeader(
                id=request.header.id,   # Echo the transaction ID
                qr=1,                   # This is a response
                aa=1,                   # We are authoritative for this zone
                rd=request.header.rd,   # Echo recursion desired
                ra=1,                   # We support recursion
                rcode=RCode.NOERROR,
                qdcount=1,
                ancount=len(local_records),
            ),
            questions=request.questions,
            answers=local_records,
        )
        return response.to_bytes()
    else:
        # Not in our zone — check cache first
        cached = dns_cache.get(qname, qtype)
        if cached:
            # Rewrite the transaction ID to match the current request
            cached = bytearray(cached)
            struct.pack_into("!H", cached, 0, request.header.id)
            elapsed_ms = (time.time() - start) * 1000
            server_stats.record(client_addr[0], qname, type_name, "cache", elapsed_ms)
            return bytes(cached)

        # Cache miss — forward to upstream DNS
        print(f"  -> FORWARDING to {UPSTREAM_DNS}")
        upstream_response = forward_query(data)
        if upstream_response:
            # Cache the response
            dns_cache.put(qname, qtype, upstream_response)
            elapsed_ms = (time.time() - start) * 1000
            server_stats.record(client_addr[0], qname, type_name, "forwarded", elapsed_ms)
            # Parse to display what we got
            resp = DNSPacket.from_bytes(upstream_response)
            for ans in resp.answers:
                print(f"  <- {ans.rdata_str}")
            return upstream_response
        else:
            # Upstream failed — return SERVFAIL
            elapsed_ms = (time.time() - start) * 1000
            server_stats.record(client_addr[0], qname, type_name, "failed", elapsed_ms)
            response = DNSPacket(
                header=DNSHeader(
                    id=request.header.id,
                    qr=1,
                    rcode=RCode.SERVFAIL,
                    qdcount=1,
                ),
                questions=request.questions,
            )
            return response.to_bytes()


# =============================================================================
# MAIN SERVER LOOP
# =============================================================================


def run_server(host: str = "127.0.0.1", port: int = 2053):
    """Start the DNS server."""
    load_zone()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind((host, port))

    print(f"DNS Server listening on {host}:{port}")
    print(f"Upstream DNS: {UPSTREAM_DNS}")
    print(f"\nTest with:")
    print(f"  dig @127.0.0.1 -p {port} hello.local")
    print(f"  dig @127.0.0.1 -p {port} google.com")
    print(f"  dig @127.0.0.1 -p {port} myapp.local")
    print()

    try:
        while True:
            data, addr = sock.recvfrom(1024)
            try:
                response = handle_query(data, addr)
                sock.sendto(response, addr)
            except Exception as e:
                print(f"  [!] Error handling query from {addr}: {e}")
    except KeyboardInterrupt:
        print(f"\n{dns_cache.stats()}")
        print(f"\n{server_stats.summary()}")
        print("Shutting down.")
    finally:
        sock.close()


if __name__ == "__main__":
    run_server()
