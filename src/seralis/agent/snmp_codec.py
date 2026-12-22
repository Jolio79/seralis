"""Pure-Python minimal SNMP BER ASN.1 codec & local loopback UDP simulator (0 external deps).

Supports real UDP SNMP GET requests & responses (INTEGER, OCTET STRING, Gauge32, Counter32,
OBJECT IDENTIFIER) so Seralis can poll read-only physical OIDs and test real wire packets
100 % offline on 127.0.0.1 without fragile third-party SNMP libraries.
"""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass
from typing import Self

TAG_INT = 0x02
TAG_OCTET_STR = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
PDU_GET_REQUEST = 0xA0
PDU_GET_RESPONSE = 0xA2


@dataclass(frozen=True)
class SnmpPacket:
    """Decoded minimal SNMP GET-REQUEST / GET-RESPONSE wire packet."""

    version: int
    community: str
    pdu_type: int
    request_id: int
    oid: str
    value: int | str | None


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    chunks: list[int] = []
    n = length
    while n > 0:
        chunks.append(n & 0xFF)
        n >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks), *chunks])


def _encode_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(body)) + body


def _encode_int(val: int, tag: int = TAG_INT) -> bytes:
    if val == 0:
        return _encode_tlv(tag, b"\x00")
    size = max(1, (val.bit_length() + 8) // 8)
    raw = val.to_bytes(size, byteorder="big", signed=True)
    # Trim redundant leading sign bytes
    while len(raw) > 1 and (
        (raw[0] == 0x00 and (raw[1] & 0x80) == 0) or (raw[0] == 0xFF and (raw[1] & 0x80) != 0)
    ):
        raw = raw[1:]
    return _encode_tlv(tag, raw)


def _encode_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for arc in parts[2:]:
        if arc < 0x80:
            out.append(arc)
        else:
            enc: list[int] = [arc & 0x7F]
            rem = arc >> 7
            while rem > 0:
                enc.append(0x80 | (rem & 0x7F))
                rem >>= 7
            enc.reverse()
            out.extend(enc)
    return _encode_tlv(TAG_OID, bytes(out))


def _decode_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("Truncated BER TLV header.")
    tag = buf[offset]
    offset += 1
    first_len = buf[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        n_octets = first_len & 0x7F
        length = int.from_bytes(buf[offset : offset + n_octets], "big")
        offset += n_octets
    end = offset + length
    if end > len(buf):
        raise ValueError("Truncated BER TLV payload.")
    return tag, buf[offset:end], end


def _decode_oid(body: bytes) -> str:
    if not body:
        return ""
    arcs = [body[0] // 40, body[0] % 40]
    val = 0
    for b in body[1:]:
        val = (val << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def build_snmp_get_packet(community: str, request_id: int, oid: str) -> bytes:
    """Build a standard SNMPv2c GET-REQUEST BER packet for a single OID."""
    varbind = _encode_tlv(TAG_SEQUENCE, _encode_oid(oid) + _encode_tlv(TAG_NULL, b""))
    varbind_list = _encode_tlv(TAG_SEQUENCE, varbind)
    pdu_body = _encode_int(request_id) + _encode_int(0) + _encode_int(0) + varbind_list
    pdu = _encode_tlv(PDU_GET_REQUEST, pdu_body)
    msg_body = _encode_int(1) + _encode_tlv(TAG_OCTET_STR, community.encode("utf-8")) + pdu
    return _encode_tlv(TAG_SEQUENCE, msg_body)


def build_snmp_response_packet(
    community: str, request_id: int, oid: str, value: int | str
) -> bytes:
    """Build a standard SNMPv2c GET-RESPONSE BER packet carrying an int or string value."""
    val_tlv = (
        _encode_int(value)
        if isinstance(value, int)
        else _encode_tlv(TAG_OCTET_STR, value.encode("utf-8"))
    )
    varbind = _encode_tlv(TAG_SEQUENCE, _encode_oid(oid) + val_tlv)
    varbind_list = _encode_tlv(TAG_SEQUENCE, varbind)
    pdu_body = _encode_int(request_id) + _encode_int(0) + _encode_int(0) + varbind_list
    pdu = _encode_tlv(PDU_GET_RESPONSE, pdu_body)
    msg_body = _encode_int(1) + _encode_tlv(TAG_OCTET_STR, community.encode("utf-8")) + pdu
    return _encode_tlv(TAG_SEQUENCE, msg_body)


def parse_snmp_packet(packet: bytes) -> SnmpPacket:
    """Decode a minimal SNMPv2c GET-REQUEST or GET-RESPONSE packet."""
    tag, seq, _ = _decode_tlv(packet, 0)
    if tag != TAG_SEQUENCE:
        raise ValueError("Expected SNMP outer SEQUENCE.")
    _, ver_b, pos = _decode_tlv(seq, 0)
    version = int.from_bytes(ver_b, "big", signed=True)
    _, comm_b, pos = _decode_tlv(seq, pos)
    community = comm_b.decode("utf-8", errors="replace")
    pdu_type, pdu_b, _ = _decode_tlv(seq, pos)

    _, req_b, ppos = _decode_tlv(pdu_b, 0)
    req_id = int.from_bytes(req_b, "big", signed=True)
    _, _, ppos = _decode_tlv(pdu_b, ppos)  # error-status
    _, _, ppos = _decode_tlv(pdu_b, ppos)  # error-index
    _, vbl_b, _ = _decode_tlv(pdu_b, ppos)
    _, vb_b, _ = _decode_tlv(vbl_b, 0)
    _, oid_b, vpos = _decode_tlv(vb_b, 0)
    oid = _decode_oid(oid_b)
    vtag, val_b, _ = _decode_tlv(vb_b, vpos)

    value: int | str | None
    if vtag == TAG_NULL:
        value = None
    elif vtag in (TAG_INT, TAG_COUNTER32, TAG_GAUGE32):
        signed = vtag == TAG_INT
        value = int.from_bytes(val_b, "big", signed=signed)
    else:
        value = val_b.decode("utf-8", errors="replace")

    return SnmpPacket(
        version=version,
        community=community,
        pdu_type=pdu_type,
        request_id=req_id,
        oid=oid,
        value=value,
    )


def snmp_get_udp(
    host: str,
    port: int,
    oid: str,
    *,
    community: str = "seralis-ro",
    request_id: int = 1001,
    timeout_s: float = 1.5,
) -> SnmpPacket:
    """Send a real UDP SNMP GET request and decode the BER response."""
    req = build_snmp_get_packet(community, request_id, oid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_s)
        sock.sendto(req, (host, port))
        raw_resp, _ = sock.recvfrom(4096)
    return parse_snmp_packet(raw_resp)


class LocalSnmpSimulator:
    """In-process UDP SNMP responder on 127.0.0.1 for 100 % offline protocol tests."""

    def __init__(self, oid_values: dict[str, int | str], community: str = "seralis-ro") -> None:
        self._oid_values = dict(oid_values)
        self._community = community
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.port: int = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                pkt = parse_snmp_packet(data)
                if pkt.community != self._community:
                    continue
                val = self._oid_values.get(pkt.oid, "NO_SUCH_OBJECT")
                resp = build_snmp_response_packet(self._community, pkt.request_id, pkt.oid, val)
                self._sock.sendto(resp, addr)
            except ValueError:
                continue

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=1.0)
