"""Native Apache-2.0 RFC 7296 / RFC 9370 / RFC 8784 IKEv2 PQC probe & offline packet decoder.

Zero GPL dependency (replaces ike-scan). Active UDP probing is strictly opt-in and gated by
explicit RoE authorization + hard rate limiting.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Literal

from pydantic import BaseModel, Field

from seralis.core.errors import GuardViolationError
from seralis.pqc.policy import PqcProfile, classify_algorithm

# IKEv2 Constants (RFC 7296, RFC 8784, RFC 9370)
IKEV2_VERSION = 0x20
EXCHANGE_IKE_SA_INIT = 34
PAYLOAD_SA = 33
PAYLOAD_NOTIFY = 41

TRANSFORM_TYPE_ENCR = 1
TRANSFORM_TYPE_PRF = 2
TRANSFORM_TYPE_INTEG = 3
TRANSFORM_TYPE_KE = 4
TRANSFORM_TYPE_ADDKE1 = 6  # RFC 9370 Additional Key Exchange (ML-KEM hybrid)

NOTIFY_USE_PPK = 16436  # RFC 8784 Post-Quantum Pre-Shared Keys
NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED = 16438  # RFC 9242 / RFC 9370

_KE_NAMES: dict[int, tuple[str, int | None, bool]] = {
    1: ("DH-MODP-768", 768, False),
    2: ("DH-MODP-1024", 1024, False),
    5: ("DH-MODP-1536", 1536, False),
    14: ("DH-MODP-2048", 2048, False),
    15: ("DH-MODP-3072", 3072, False),
    16: ("DH-MODP-4096", 4096, False),
    19: ("ECDH-P256", 256, False),
    20: ("ECDH-P384", 384, False),
    21: ("ECDH-P521", 521, False),
    31: ("Curve25519", 256, False),
    35: ("ML-KEM-512", 512, True),
    36: ("ML-KEM-768", 768, True),
    37: ("ML-KEM-1024", 1024, True),
}

_ENCR_NAMES: dict[int, str] = {
    12: "AES-CBC",
    20: "AES-GCM-16",
    28: "ChaCha20-Poly1305",
}


class IkeDecodedResult(BaseModel):
    """Decoded IKEv2 SA_INIT packet + NIST IR 8547 / RFC 9370 / RFC 8784 PQC assessment."""

    target: str = "offline-capture"
    ike_version: str
    exchange_type: int
    key_exchanges: list[str] = Field(default_factory=list)
    additional_key_exchanges: list[str] = Field(default_factory=list)
    encryption_algorithms: list[str] = Field(default_factory=list)
    supports_rfc9370_hybrid: bool = False
    supports_rfc8784_ppk: bool = False
    pqc_verdict: Literal["pqc_ready", "hybrid_transition", "quantum_vulnerable", "unknown"]
    disallowed_after: str | None = None
    recommendation: str


def build_ike_sa_init_probe(
    *,
    initiator_spi: bytes = b"\x5e\x4a\x11\x50\x00\x00\x00\x01",
    include_ppk_notify: bool = True,
    include_rfc9370_addke: bool = True,
) -> bytes:
    """Build a minimal RFC 7296 IKE_SA_INIT probe packet (with optional RFC 8784/9370 payloads)."""
    if len(initiator_spi) != 8:
        raise ValueError("initiator_spi must be exactly 8 bytes.")

    transforms: list[tuple[int, int]] = [
        (TRANSFORM_TYPE_ENCR, 20),  # AES-GCM-16
        (TRANSFORM_TYPE_PRF, 5),  # HMAC-SHA2-256
        (TRANSFORM_TYPE_KE, 14),  # DH-MODP-2048
    ]
    if include_rfc9370_addke:
        transforms.append((TRANSFORM_TYPE_ADDKE1, 36))  # ML-KEM-768

    t_bytes = bytearray()
    for idx, (t_type, t_id) in enumerate(transforms):
        is_last = 0 if idx == len(transforms) - 1 else 3
        t_bytes.extend(struct.pack("!BBHBBH", is_last, 0, 8, t_type, 0, t_id))

    proposal_len = 8 + len(t_bytes)
    proposal = struct.pack("!BBHBBBB", 0, 0, proposal_len, 1, 1, 0, len(transforms)) + bytes(
        t_bytes
    )

    notify_payloads = bytearray()
    if include_ppk_notify:
        next_n = PAYLOAD_NOTIFY if include_rfc9370_addke else 0
        notify_payloads.extend(struct.pack("!BBHBBH", next_n, 0, 8, 0, 0, NOTIFY_USE_PPK))
    if include_rfc9370_addke:
        notify_payloads.extend(
            struct.pack("!BBHBBH", 0, 0, 8, 0, 0, NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED)
        )

    sa_next = PAYLOAD_NOTIFY if notify_payloads else 0
    sa_payload = struct.pack("!BBH", sa_next, 0, 4 + len(proposal)) + proposal

    total_len = 28 + len(sa_payload) + len(notify_payloads)
    header = struct.pack(
        "!8s8sBBBBII",
        initiator_spi,
        b"\x00" * 8,
        PAYLOAD_SA,
        IKEV2_VERSION,
        EXCHANGE_IKE_SA_INIT,
        0x08,  # Initiator flag
        0,
        total_len,
    )
    return header + sa_payload + bytes(notify_payloads)


def decode_ike_sa_init_packet(
    raw_bytes: bytes,
    *,
    target: str = "offline-capture",
    profile: PqcProfile = "standard",
) -> IkeDecodedResult:
    """Decode an IKEv2 SA_INIT binary packet and evaluate RFC 9370 / RFC 8784 / NIST IR 8547."""
    if len(raw_bytes) < 28:
        raise ValueError(f"IKEv2 packet too short ({len(raw_bytes)} bytes < 28-byte header).")

    _ispi, _rspi, next_payload, version, exchange, _flags, _msg_id, length = struct.unpack(
        "!8s8sBBBBII", raw_bytes[:28]
    )
    if length > len(raw_bytes) or length < 28:
        raise ValueError(f"Invalid IKEv2 length field ({length} vs {len(raw_bytes)} bytes).")

    ke_list: list[str] = []
    addke_list: list[str] = []
    encr_list: list[str] = []
    has_ppk = False
    has_intermediate = False

    offset = 28
    curr_payload = next_payload
    while curr_payload != 0 and offset + 4 <= length:
        nxt, _crit, plen = struct.unpack("!BBH", raw_bytes[offset : offset + 4])
        if plen < 4 or offset + plen > length:
            break
        body = raw_bytes[offset + 4 : offset + plen]

        if curr_payload == PAYLOAD_SA:
            p_off = 0
            while p_off + 8 <= len(body):
                p_last, _, p_len, _, _, spi_len, num_t = struct.unpack(
                    "!BBHBBBB", body[p_off : p_off + 8]
                )
                if p_len < 8 or p_off + p_len > len(body):
                    break
                t_off = p_off + 8 + spi_len
                for _ in range(num_t):
                    if t_off + 8 > p_off + p_len:
                        break
                    _, _, t_len, t_type, _, t_id = struct.unpack("!BBHBBH", body[t_off : t_off + 8])
                    if t_type == TRANSFORM_TYPE_KE:
                        name = _KE_NAMES.get(t_id, (f"KE-{t_id}", None, False))[0]
                        if name not in ke_list:
                            ke_list.append(name)
                    elif t_type == TRANSFORM_TYPE_ADDKE1:
                        name = _KE_NAMES.get(t_id, (f"ADDKE-{t_id}", None, True))[0]
                        if name not in addke_list:
                            addke_list.append(name)
                    elif t_type == TRANSFORM_TYPE_ENCR:
                        ename = _ENCR_NAMES.get(t_id, f"ENCR-{t_id}")
                        if ename not in encr_list:
                            encr_list.append(ename)
                    t_off += max(t_len, 8)
                if p_last == 0:
                    break
                p_off += p_len

        elif curr_payload == PAYLOAD_NOTIFY and len(body) >= 4:
            _, _, notify_type = struct.unpack("!BBH", body[:4])
            if notify_type == NOTIFY_USE_PPK:
                has_ppk = True
            elif notify_type == NOTIFY_INTERMEDIATE_EXCHANGE_SUPPORTED:
                has_intermediate = True

        offset += plen
        curr_payload = nxt

    entry = classify_algorithm("DH-MODP-2048", profile=profile)
    disallowed = entry.disallowed_after.isoformat() if entry is not None else "2035-12-31"
    supports_hybrid = bool(addke_list) or has_intermediate

    if supports_hybrid and any("ML-KEM" in k for k in addke_list):
        verdict: Literal["pqc_ready", "hybrid_transition", "quantum_vulnerable", "unknown"] = (
            "hybrid_transition"
        )
        rec = "Hybrid IKEv2 exchange (RFC 9370, ML-KEM) found: meets the NIST IR 8547 transition."
        disallowed_out: str | None = None
    elif has_ppk:
        verdict = "hybrid_transition"
        rec = (
            "RFC 8784 PPK (post-quantum pre-shared key) active: valid interim protection. "
            "Plan the move to RFC 9370 (ML-KEM) before " + disallowed + "."
        )
        disallowed_out = disallowed
    elif ke_list:
        verdict = "quantum_vulnerable"
        rec = (
            f"Classical IKEv2 only ({', '.join(ke_list)}), without RFC 9370 or RFC 8784 PPK: "
            f"exposed to harvest now, decrypt later (disallowed after {disallowed})."
        )
        disallowed_out = disallowed
    else:
        verdict = "unknown"
        rec = "No key exchange transform in this IKE_SA_INIT packet."
        disallowed_out = None

    return IkeDecodedResult(
        target=target,
        ike_version=f"{version >> 4}.{version & 0x0F}",
        exchange_type=exchange,
        key_exchanges=ke_list,
        additional_key_exchanges=addke_list,
        encryption_algorithms=encr_list,
        supports_rfc9370_hybrid=supports_hybrid,
        supports_rfc8784_ppk=has_ppk,
        pqc_verdict=verdict,
        disallowed_after=disallowed_out,
        recommendation=rec,
    )


def active_probe_ikev2(
    host: str,
    *,
    port: int = 500,
    roe_reference: str = "",
    authorized: bool = False,
    timeout_s: float = 3.0,
    profile: PqcProfile = "standard",
) -> IkeDecodedResult:
    """Strictly opt-in UDP 500/4500 IKEv2 probe gated by written RoE authorization (SG-04)."""
    if not authorized or not roe_reference.strip():
        raise GuardViolationError(
            "SG-04",
            "Active IKEv2 probe blocked: --i-am-authorized and --roe-reference are required.",
        )
    if port not in (500, 4500):
        raise GuardViolationError("SG-04", f"IKEv2 port not allowed ({port}, only 500 or 4500).")

    packet = build_ike_sa_init_probe()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(min(max(timeout_s, 0.5), 5.0))
        sock.sendto(packet, (host, port))
        response, _ = sock.recvfrom(4096)
    time.sleep(0.05)
    return decode_ike_sa_init_packet(response, target=f"{host}:{port}", profile=profile)
