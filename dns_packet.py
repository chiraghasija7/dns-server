"""
DNS Packet Parser & Builder

DNS messages are binary — every field is packed into specific byte positions.
This module handles encoding/decoding DNS packets.
"""

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


class QType(IntEnum):
    """DNS Record Types — each type maps a domain to different data."""
    A = 1       # Domain -> IPv4 address (most common!)
    NS = 2      # Domain -> authoritative nameserver
    CNAME = 5   # Domain -> alias (canonical name)
    MX = 15     # Domain -> mail server
    TXT = 16    # Domain -> arbitrary text
    AAAA = 28   # Domain -> IPv6 address


class QClass(IntEnum):
    IN = 1  # Internet — the only class anyone uses


class RCode(IntEnum):
    """Response codes — did the query succeed?"""
    NOERROR = 0   # All good
    FORMERR = 1   # Malformed query
    SERVFAIL = 2  # Server failed
    NXDOMAIN = 3  # Domain doesn't exist
    NOTIMP = 4    # Not implemented
    REFUSED = 5   # Server refused


# =============================================================================
# DNS HEADER (12 bytes)
#
# The header is ALWAYS 12 bytes, laid out like this:
#
#   0  1  2  3  4  5  6  7  8  9  10 11 12 13 14 15
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
#  |                      ID                         |  <- 2 bytes: transaction ID
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
#  |QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE    |  <- 2 bytes: flags
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
#  |                    QDCOUNT                       |  <- 2 bytes: # of questions
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
#  |                    ANCOUNT                       |  <- 2 bytes: # of answers
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
#  |                    NSCOUNT                       |  <- 2 bytes: # of authority records
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
#  |                    ARCOUNT                       |  <- 2 bytes: # of additional records
#  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
# =============================================================================


@dataclass
class DNSHeader:
    id: int = 0           # Transaction ID — client sets this, server echoes it back
    qr: int = 0           # 0 = query, 1 = response
    opcode: int = 0       # 0 = standard query
    aa: int = 0           # Authoritative Answer
    tc: int = 0           # Truncated (message too big for UDP)
    rd: int = 0           # Recursion Desired (client wants recursive lookup)
    ra: int = 0           # Recursion Available (server supports recursion)
    z: int = 0            # Reserved, must be 0
    rcode: int = 0        # Response code
    qdcount: int = 0      # Number of questions
    ancount: int = 0      # Number of answer records
    nscount: int = 0      # Number of authority records
    arcount: int = 0      # Number of additional records

    def to_bytes(self) -> bytes:
        """Pack header into 12 bytes."""
        # Pack all the flag bits into a single 16-bit value
        flags = (
            (self.qr << 15)
            | (self.opcode << 11)
            | (self.aa << 10)
            | (self.tc << 9)
            | (self.rd << 8)
            | (self.ra << 7)
            | (self.z << 4)
            | self.rcode
        )
        # '!HHHHHH' = network byte order (big-endian), 6 unsigned shorts
        return struct.pack(
            "!HHHHHH",
            self.id, flags,
            self.qdcount, self.ancount,
            self.nscount, self.arcount,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "DNSHeader":
        """Unpack 12 bytes into a DNSHeader."""
        id_, flags, qdcount, ancount, nscount, arcount = struct.unpack(
            "!HHHHHH", data[:12]
        )
        return cls(
            id=id_,
            qr=(flags >> 15) & 1,
            opcode=(flags >> 11) & 0xF,
            aa=(flags >> 10) & 1,
            tc=(flags >> 9) & 1,
            rd=(flags >> 8) & 1,
            ra=(flags >> 7) & 1,
            z=(flags >> 4) & 0x7,
            rcode=flags & 0xF,
            qdcount=qdcount,
            ancount=ancount,
            nscount=nscount,
            arcount=arcount,
        )

    def __str__(self) -> str:
        return (
            f"DNS Header:\n"
            f"  ID: {self.id} (0x{self.id:04x})\n"
            f"  QR: {self.qr} ({'Response' if self.qr else 'Query'})\n"
            f"  Opcode: {self.opcode}\n"
            f"  AA: {self.aa} (Authoritative: {'Yes' if self.aa else 'No'})\n"
            f"  TC: {self.tc} (Truncated: {'Yes' if self.tc else 'No'})\n"
            f"  RD: {self.rd} (Recursion Desired: {'Yes' if self.rd else 'No'})\n"
            f"  RA: {self.ra} (Recursion Available: {'Yes' if self.ra else 'No'})\n"
            f"  RCODE: {self.rcode} ({RCode(self.rcode).name})\n"
            f"  Questions: {self.qdcount}, Answers: {self.ancount}, "
            f"Authority: {self.nscount}, Additional: {self.arcount}"
        )


# =============================================================================
# DNS NAME ENCODING
#
# Domain names are encoded as a sequence of "labels":
#   "google.com" -> [6]google[3]com[0]
#
# Each label is: length byte + that many ASCII characters
# The name ends with a 0-length label (null byte)
# =============================================================================


def encode_name(domain: str) -> bytes:
    """Encode a domain name into DNS wire format.

    Example: "google.com" -> b'\x06google\x03com\x00'
    """
    parts = []
    for label in domain.rstrip(".").split("."):
        encoded = label.encode("ascii")
        parts.append(bytes([len(encoded)]) + encoded)
    parts.append(b"\x00")  # terminating null byte
    return b"".join(parts)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a domain name from DNS wire format.

    Handles pointer compression (0xC0 prefix) where names can reference
    earlier parts of the packet to save space.

    Returns (domain_name, new_offset).
    """
    labels = []
    jumped = False
    original_offset = offset
    max_offset = offset

    while True:
        if offset >= len(data):
            break

        length = data[offset]

        # Check for pointer (top 2 bits set = 11xxxxxx)
        if (length & 0xC0) == 0xC0:
            if not jumped:
                max_offset = offset + 2
            # Pointer is 2 bytes: 11PPPPPP PPPPPPPP (14-bit offset)
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            offset = pointer
            jumped = True
            continue

        if length == 0:
            if not jumped:
                max_offset = offset + 1
            break

        offset += 1
        labels.append(data[offset:offset + length].decode("ascii"))
        offset += length

    return ".".join(labels), max_offset


# =============================================================================
# DNS QUESTION
#
# "What are you asking about?"
#  +--+--+--+--+--+--+--+--+
#  |         QNAME          |  <- variable length domain name
#  +--+--+--+--+--+--+--+--+
#  |         QTYPE          |  <- 2 bytes (A=1, AAAA=28, etc.)
#  +--+--+--+--+--+--+--+--+
#  |         QCLASS         |  <- 2 bytes (IN=1 for Internet)
#  +--+--+--+--+--+--+--+--+
# =============================================================================


@dataclass
class DNSQuestion:
    name: str = ""
    qtype: int = QType.A
    qclass: int = QClass.IN

    def to_bytes(self) -> bytes:
        return encode_name(self.name) + struct.pack("!HH", self.qtype, self.qclass)

    @classmethod
    def from_bytes(cls, data: bytes, offset: int) -> tuple["DNSQuestion", int]:
        name, offset = decode_name(data, offset)
        qtype, qclass = struct.unpack("!HH", data[offset:offset + 4])
        return cls(name=name, qtype=qtype, qclass=qclass), offset + 4

    def __str__(self) -> str:
        type_name = QType(self.qtype).name if self.qtype in QType._value2member_map_ else str(self.qtype)
        return f"  {self.name}  type={type_name}  class=IN"


# =============================================================================
# DNS RESOURCE RECORD (Answer/Authority/Additional)
#
# "Here's the answer to your question."
#  +--+--+--+--+--+--+--+--+
#  |         NAME           |  <- domain name (often a pointer)
#  +--+--+--+--+--+--+--+--+
#  |         TYPE           |  <- 2 bytes
#  +--+--+--+--+--+--+--+--+
#  |         CLASS          |  <- 2 bytes
#  +--+--+--+--+--+--+--+--+
#  |         TTL            |  <- 4 bytes (time to live in seconds)
#  +--+--+--+--+--+--+--+--+
#  |        RDLENGTH        |  <- 2 bytes (length of RDATA)
#  +--+--+--+--+--+--+--+--+
#  |         RDATA          |  <- variable (the actual data, e.g. IP address)
#  +--+--+--+--+--+--+--+--+
# =============================================================================


@dataclass
class DNSRecord:
    name: str = ""
    rtype: int = QType.A
    rclass: int = QClass.IN
    ttl: int = 300         # Time to live: how long (seconds) to cache this
    rdata: bytes = b""

    def to_bytes(self) -> bytes:
        name_bytes = encode_name(self.name)
        header = struct.pack("!HHIH", self.rtype, self.rclass, self.ttl, len(self.rdata))
        return name_bytes + header + self.rdata

    @classmethod
    def from_bytes(cls, data: bytes, offset: int) -> tuple["DNSRecord", int]:
        name, offset = decode_name(data, offset)
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        return cls(name=name, rtype=rtype, rclass=rclass, ttl=ttl, rdata=rdata), offset + rdlength

    @property
    def rdata_str(self) -> str:
        """Human-readable representation of the record data."""
        if self.rtype == QType.A and len(self.rdata) == 4:
            return ".".join(str(b) for b in self.rdata)
        if self.rtype == QType.AAAA and len(self.rdata) == 16:
            parts = struct.unpack("!8H", self.rdata)
            return ":".join(f"{p:04x}" for p in parts)
        if self.rtype in (QType.CNAME, QType.NS):
            name, _ = decode_name(self.rdata, 0)
            return name
        return self.rdata.hex()

    def __str__(self) -> str:
        type_name = QType(self.rtype).name if self.rtype in QType._value2member_map_ else str(self.rtype)
        return f"  {self.name}  type={type_name}  ttl={self.ttl}  {self.rdata_str}"


# =============================================================================
# FULL DNS PACKET
# =============================================================================


@dataclass
class DNSPacket:
    header: DNSHeader = field(default_factory=DNSHeader)
    questions: list[DNSQuestion] = field(default_factory=list)
    answers: list[DNSRecord] = field(default_factory=list)
    authorities: list[DNSRecord] = field(default_factory=list)
    additionals: list[DNSRecord] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        parts = [self.header.to_bytes()]
        for q in self.questions:
            parts.append(q.to_bytes())
        for a in self.answers:
            parts.append(a.to_bytes())
        for a in self.authorities:
            parts.append(a.to_bytes())
        for a in self.additionals:
            parts.append(a.to_bytes())
        return b"".join(parts)

    @classmethod
    def from_bytes(cls, data: bytes) -> "DNSPacket":
        header = DNSHeader.from_bytes(data)
        offset = 12

        questions = []
        for _ in range(header.qdcount):
            q, offset = DNSQuestion.from_bytes(data, offset)
            questions.append(q)

        answers = []
        for _ in range(header.ancount):
            r, offset = DNSRecord.from_bytes(data, offset)
            answers.append(r)

        authorities = []
        for _ in range(header.nscount):
            r, offset = DNSRecord.from_bytes(data, offset)
            authorities.append(r)

        additionals = []
        for _ in range(header.arcount):
            r, offset = DNSRecord.from_bytes(data, offset)
            additionals.append(r)

        return cls(header=header, questions=questions, answers=answers,
                   authorities=authorities, additionals=additionals)

    def __str__(self) -> str:
        lines = [str(self.header)]
        if self.questions:
            lines.append("\nQuestions:")
            lines.extend(str(q) for q in self.questions)
        if self.answers:
            lines.append("\nAnswers:")
            lines.extend(str(a) for a in self.answers)
        if self.authorities:
            lines.append("\nAuthority:")
            lines.extend(str(a) for a in self.authorities)
        if self.additionals:
            lines.append("\nAdditional:")
            lines.extend(str(a) for a in self.additionals)
        return "\n".join(lines)


# =============================================================================
# HELPER: Build a standard query
# =============================================================================


def build_query(domain: str, qtype: int = QType.A) -> DNSPacket:
    """Build a DNS query packet for a domain."""
    import random
    return DNSPacket(
        header=DNSHeader(
            id=random.randint(0, 65535),
            rd=1,  # We want recursion
            qdcount=1,
        ),
        questions=[DNSQuestion(name=domain, qtype=qtype)],
    )
