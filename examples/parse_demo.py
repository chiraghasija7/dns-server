"""
Demo 1: Send a real DNS query and parse the response.

This sends a UDP packet to Google's DNS server (8.8.8.8) asking
"what is the IP address for google.com?" — then we parse the raw
bytes of the response.
"""

import socket
from dnsserver.packet import build_query, DNSPacket, QType

def query_dns(domain: str, qtype: int = QType.A, server: str = "8.8.8.8"):
    """Send a DNS query and return the parsed response."""
    # Build the query packet
    query = build_query(domain, qtype)
    query_bytes = query.to_bytes()

    print(f"=== Querying {server} for {domain} (type {QType(qtype).name}) ===\n")
    print(f"Query packet ({len(query_bytes)} bytes):")
    print(f"  Raw hex: {query_bytes.hex()}")
    print(f"\n{query}\n")
    print("=" * 50)

    # Send via UDP to port 53
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    sock.sendto(query_bytes, (server, 53))

    # Receive response
    response_bytes, _ = sock.recvfrom(1024)
    sock.close()

    print(f"\nResponse packet ({len(response_bytes)} bytes):")
    print(f"  Raw hex: {response_bytes.hex()}")

    # Parse the response
    response = DNSPacket.from_bytes(response_bytes)
    print(f"\n{response}")
    return response


if __name__ == "__main__":
    # Query A record for google.com
    print("\n" + "=" * 60)
    print("  DEMO: Looking up google.com A record")
    print("=" * 60 + "\n")
    query_dns("google.com")

    # Query A record for example.com
    print("\n\n" + "=" * 60)
    print("  DEMO: Looking up example.com A record")
    print("=" * 60 + "\n")
    query_dns("example.com")
