"""
Recursive DNS Resolver — walks the DNS tree from root to answer.

Instead of forwarding to 8.8.8.8, this does what 8.8.8.8 does internally:
  1. Start at a root nameserver (e.g., 198.41.0.4 — a.root-servers.net)
  2. Follow referrals down the hierarchy: root → TLD → authoritative
  3. Return the final answer

This is the core of what makes Cloudflare/Google DNS actual "resolvers"
vs our simple "forwarder".
"""

import socket
import struct
from dnsserver.packet import (
    DNSPacket, DNSHeader, DNSQuestion, DNSRecord,
    QType, QClass, RCode, build_query, encode_name,
)

# The 13 root nameservers — the starting point of ALL DNS resolution.
# These IPs are hardcoded into every recursive resolver on Earth.
# They're managed by organizations like ICANN, Verisign, NASA, US Army, etc.
ROOT_SERVERS = [
    ("198.41.0.4", "a.root-servers.net"),       # Verisign
    ("199.9.14.201", "b.root-servers.net"),      # USC-ISI
    ("192.33.4.12", "c.root-servers.net"),       # Cogent
    ("199.7.91.13", "d.root-servers.net"),       # University of Maryland
    ("192.203.230.10", "e.root-servers.net"),    # NASA
    ("192.5.5.241", "f.root-servers.net"),       # ISC
    ("192.112.36.4", "g.root-servers.net"),      # US DoD
    ("198.97.190.53", "h.root-servers.net"),     # US Army
    ("192.36.148.17", "i.root-servers.net"),     # Netnod (Sweden)
    ("192.58.128.30", "j.root-servers.net"),     # Verisign
    ("193.0.14.129", "k.root-servers.net"),      # RIPE NCC
    ("199.7.83.42", "l.root-servers.net"),       # ICANN
    ("202.12.27.33", "m.root-servers.net"),      # WIDE Project (Japan)
]


def send_query(domain: str, qtype: int, server_ip: str, timeout: float = 3.0) -> DNSPacket | None:
    """Send a DNS query to a specific server and return the parsed response."""
    query = build_query(domain, qtype)
    # Don't request recursion — we're doing it ourselves!
    query.header.rd = 0

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.sendto(query.to_bytes(), (server_ip, 53))
        data, _ = sock.recvfrom(4096)
        sock.close()
        return DNSPacket.from_bytes(data)
    except (socket.timeout, OSError):
        return None


def extract_nameserver_ips(response: DNSPacket) -> list[str]:
    """Extract nameserver IPs from the additional section (glue records).

    When a TLD server says "ask ns1.google.com", it helpfully includes
    ns1.google.com's IP in the additional section — these are called
    "glue records" and they prevent a chicken-and-egg problem.
    """
    ips = []
    for record in response.additionals:
        if record.rtype == QType.A and len(record.rdata) == 4:
            ip = ".".join(str(b) for b in record.rdata)
            ips.append(ip)
    return ips


def extract_nameserver_names(response: DNSPacket) -> list[str]:
    """Extract nameserver domain names from the authority section."""
    names = []
    for record in response.authorities:
        if record.rtype == QType.NS:
            from dnsserver.packet import decode_name
            name, _ = decode_name(record.rdata, 0)
            names.append(name)
    return names


def resolve(domain: str, qtype: int = QType.A, trace: bool = False) -> DNSPacket | None:
    """
    Recursively resolve a domain name by walking the DNS hierarchy.

    This is what happens inside Cloudflare's 1.1.1.1 or Google's 8.8.8.8
    for every single query they receive.
    """
    # Start with root servers
    nameservers = [ip for ip, _ in ROOT_SERVERS[:3]]  # Try first 3 roots

    if trace:
        print(f"\n{'='*60}")
        print(f"  RESOLVING: {domain} (type {QType(qtype).name})")
        print(f"{'='*60}")

    # Walk the hierarchy — typically 2-4 steps
    for depth in range(10):  # Max 10 referrals (safety limit)
        if trace:
            print(f"\n  Step {depth + 1}: Querying {nameservers[0]}")

        # Try each nameserver until one responds
        response = None
        for ns_ip in nameservers:
            response = send_query(domain, qtype, ns_ip)
            if response:
                break

        if response is None:
            if trace:
                print(f"  ✗ All nameservers failed to respond")
            return None

        # Case 1: We got an answer! (ANCOUNT > 0 and QR=1)
        if response.header.ancount > 0 and response.header.qr == 1:
            if trace:
                for ans in response.answers:
                    print(f"  ✓ ANSWER: {ans.name} → {ans.rdata_str} (TTL={ans.ttl})")
            return response

        # Case 2: NXDOMAIN — domain doesn't exist
        if response.header.rcode == RCode.NXDOMAIN:
            if trace:
                print(f"  ✗ NXDOMAIN: {domain} does not exist")
            return response

        # Case 3: Referral — server says "ask someone else"
        # Look for nameserver IPs in the additional section (glue records)
        ns_ips = extract_nameserver_ips(response)
        ns_names = extract_nameserver_names(response)

        if trace:
            for name in ns_names:
                print(f"  → Referral to: {name}")

        if ns_ips:
            nameservers = ns_ips
        elif ns_names:
            # No glue records — we need to resolve the nameserver's IP first!
            # This is a recursive sub-query (the "chicken-and-egg" case)
            if trace:
                print(f"  → No glue records, resolving {ns_names[0]} first...")
            ns_response = resolve(ns_names[0], QType.A, trace=False)
            if ns_response and ns_response.answers:
                nameservers = []
                for ans in ns_response.answers:
                    if ans.rtype == QType.A and len(ans.rdata) == 4:
                        nameservers.append(".".join(str(b) for b in ans.rdata))
                if not nameservers:
                    return None
            else:
                return None
        else:
            # No referral info at all
            if trace:
                print(f"  ✗ No referral and no answer — giving up")
            return None

    if trace:
        print(f"  ✗ Max referral depth reached")
    return None


# =============================================================================
# DEMO: Watch the resolver walk the DNS tree
# =============================================================================

if __name__ == "__main__":
    import sys

    domains = sys.argv[1:] if len(sys.argv) > 1 else [
        "google.com",
        "github.com",
        "en.wikipedia.org",
    ]

    for domain in domains:
        result = resolve(domain, QType.A, trace=True)
        if result and result.answers:
            print(f"\n  FINAL: {domain} → {result.answers[0].rdata_str}")
        else:
            print(f"\n  FAILED to resolve {domain}")
        print()
