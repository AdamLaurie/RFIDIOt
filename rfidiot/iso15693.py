#  iso15693.py - ISO/IEC 15693 + NXP ICODE protocol layer for RFIDIOt
# -*- coding: utf-8 -*-
#
#  Copyright 2026 Adam Laurie <adam@algroup.co.uk>
#
#  This code is copyright (c) Adam Laurie, 2026, All rights reserved.
#
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation; either version 2 of the License, or
#  (at your option) any later version.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
"""
ISO/IEC 15693 (vicinity cards, 13.56 MHz) + NXP ICODE custom command layer.

This module is **reader-agnostic**: it only builds command frames and parses
responses. The bytes are put on the air by ``card.iso15693_transceive()`` in
RFIDIOt.py, which dispatches to whatever reader back-end is open (native 15693 on
a Proxmark3 today; libnfc / PC-SC native are stubbed). It mirrors the design of
pace.py, which likewise drives an ``rfidiot.card`` instance.

Block read/write are additionally reachable on a PC/SC storage-card reader (e.g.
the OMNIKEY CardMan 5321) *without* native transceive, via ``card.readblock()`` /
``card.writeblock()`` (FF B0 / FF D6) - so ``ISO15693 READ/WRITE/DUMP`` work there
too. The native-only commands (system info, security status, AFI/DSFID, EAS, the
originality signature, ...) still need the Proxmark.

Frames are built **without** the trailing 2-byte CRC: the transceive layer (or
the reader, e.g. Proxmark ``hf 15 raw -c``) appends and checks it. A CRC helper
is provided for back-ends that need to add it in software.

Everything here works with no hardware attached, so the frame builders and
parsers can be exercised offline (see ``selftest()``).

References:
  * ISO/IEC 15693-3 (anticollision and transmission protocol)
  * NXP ICODE SLI/SLIX/SLIX2/DNA data sheets (SL2S2002, SL2S2602, SL2S5302, ...)
"""

# ---------------------------------------------------------------------------
# Request flags (ISO 15693-3 section 7.3.1). The meaning of bits 5-8 depends on
# whether the Inventory flag (bit 3) is set.
# ---------------------------------------------------------------------------
FLAG_SUBCARRIER = 0x01   # 0 = single sub-carrier, 1 = dual
FLAG_DATARATE = 0x02     # 0 = low data rate, 1 = high data rate
FLAG_INVENTORY = 0x04    # selects the inventory interpretation of bits 5-8
FLAG_PROTOCOL_EXT = 0x08  # protocol extension (2-byte block numbers etc.)
# Inventory flag == 0:
FLAG_SELECT = 0x10       # only the card in the Selected state answers
FLAG_ADDRESS = 0x20      # request is addressed - UID field present
FLAG_OPTION = 0x40       # meaning is command-specific
# Inventory flag == 1:
FLAG_AFI = 0x10          # AFI field is present
FLAG_NBSLOTS_1 = 0x20    # 0 = 16 slots, 1 = 1 slot
# FLAG_OPTION (0x40) is shared

# Sensible defaults: high data rate, single sub-carrier.
DEFAULT_FLAGS = FLAG_DATARATE
# Non-inventory request addressed to a specific UID, high data rate.
ADDRESSED_FLAGS = FLAG_DATARATE | FLAG_ADDRESS

# NXP manufacturer code - the second byte of every ISO 15693 custom command.
MFG_NXP = 0x04

# ---------------------------------------------------------------------------
# Command codes
# ---------------------------------------------------------------------------
CMD = {
    # --- ISO 15693-3 mandatory ---
    "INVENTORY": 0x01,
    "STAY_QUIET": 0x02,
    # --- ISO 15693-3 optional ---
    "READ_SINGLE_BLOCK": 0x20,
    "WRITE_SINGLE_BLOCK": 0x21,
    "LOCK_BLOCK": 0x22,
    "READ_MULTIPLE_BLOCKS": 0x23,
    "WRITE_MULTIPLE_BLOCKS": 0x24,
    "SELECT": 0x25,
    "RESET_TO_READY": 0x26,
    "WRITE_AFI": 0x27,
    "LOCK_AFI": 0x28,
    "WRITE_DSFID": 0x29,
    "LOCK_DSFID": 0x2A,
    "GET_SYSTEM_INFORMATION": 0x2B,
    "GET_MULTIPLE_BLOCK_SECURITY": 0x2C,
    # --- NXP ICODE custom (manufacturer code 0x04 follows the command) ---
    "INVENTORY_READ": 0xA0,
    "FAST_INVENTORY_READ": 0xA1,
    "SET_EAS": 0xA2,
    "RESET_EAS": 0xA3,
    "LOCK_EAS": 0xA4,
    "EAS_ALARM": 0xA5,
    "PASSWORD_PROTECT_EAS_AFI": 0xA6,
    "WRITE_EAS_ID": 0xA7,
    "READ_EPC": 0xA8,
    "GET_NXP_SYSTEM_INFORMATION": 0xAB,
    "GET_RANDOM_NUMBER": 0xB2,
    "SET_PASSWORD": 0xB3,
    "WRITE_PASSWORD": 0xB4,
    "LOCK_PASSWORD": 0xB5,
    "PROTECT_PAGE": 0xB6,
    "LOCK_PAGE_PROTECTION": 0xB7,
    "GET_MULTIPLE_BLOCK_PROTECTION": 0xB8,
    "DESTROY": 0xB9,
    "ENABLE_PRIVACY": 0xBA,
    "PASSWORD_PROTECTION_64BIT": 0xBB,
    "STAY_QUIET_PERSISTENT": 0xBC,
    "READ_SIGNATURE": 0xBD,
    "READ_CONFIG": 0xC0,
    "WRITE_CONFIG": 0xC1,
    "PICK_RANDOM_ID": 0xC3,
}
# reverse lookup for pretty-printing
CMD_NAME = {v: k for k, v in CMD.items()}

# Which custom commands carry the NXP manufacturer code byte after the command.
_CUSTOM = {c for c in CMD.values() if c >= 0xA0}

# ---------------------------------------------------------------------------
# Response error codes (ISO 15693-3 section 7.4.2, plus NXP extensions)
# ---------------------------------------------------------------------------
ERRORS = {
    0x01: "The command is not supported",
    0x02: "The command is not recognised (format error)",
    0x03: "The option is not supported",
    0x0F: "Unknown error",
    0x10: "The specified block is not available",
    0x11: "The specified block is already locked",
    0x12: "The specified block is locked, its content cannot be changed",
    0x13: "The specified block was not successfully programmed",
    0x14: "The specified block was not successfully locked",
    # NXP-specific
    0x40: "The password is not correct / required",
    0x81: "Command not enabled (config)",
    0xA0: "The specified block is protected",
}


class ISO15693Error(Exception):
    "raised for a card error response or a malformed reply"


# ---------------------------------------------------------------------------
# small byte/hex helpers (self-contained so the module can be used alone)
# ---------------------------------------------------------------------------
def _b2h(data) -> str:
    "bytes/bytearray -> uppercase hex string"
    return "".join("%02X" % b for b in data)


def _h2b(hexstr) -> bytearray:
    "hex string -> bytearray (spaces ignored)"
    return bytearray.fromhex("".join(hexstr.split()))


def uid_to_wire(uid_hex) -> bytearray:
    "UID as normally displayed (MSByte first, e.g. E004...) -> wire order (LSByte first)"
    b = _h2b(uid_hex)
    b.reverse()
    return b


def uid_from_wire(wire) -> str:
    "UID bytes received on the air (LSByte first) -> display order (MSByte first) hex"
    b = bytearray(wire)
    b.reverse()
    return _b2h(b)


def crc15693(data) -> bytearray:
    """ISO 15693 CRC-16 (polynomial 0x8408, preset 0xFFFF, result complemented,
    transmitted LSByte first). Returns the 2 CRC bytes in transmission order."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
    crc ^= 0xFFFF
    return bytearray([crc & 0xFF, (crc >> 8) & 0xFF])


def crc_ok(frame) -> bool:
    "True if the trailing 2 bytes of frame are a valid ISO 15693 CRC over the rest"
    data = _h2b(frame) if isinstance(frame, str) else bytearray(frame)
    if len(data) < 3:
        return False
    return crc15693(data[:-2]) == data[-2:]


# ---------------------------------------------------------------------------
# frame builder
# ---------------------------------------------------------------------------
def build(command, flags=DEFAULT_FLAGS, uid=None, data=b"", mfg=MFG_NXP) -> bytearray:
    """Assemble an ISO 15693 request frame (no CRC).

    Layout: flags, command, [mfg code if custom], [UID LSByte-first if the
    Address flag is set], data.

    command : int command code, or a name from CMD.
    flags   : request-flags byte. Set FLAG_ADDRESS and pass uid for an
              addressed request.
    uid     : UID hex string (display order) - only emitted if FLAG_ADDRESS set.
    data    : command parameters (bytes/bytearray or hex string).
    mfg     : manufacturer code for custom (>= 0xA0) commands (default NXP 0x04).
    """
    if isinstance(command, str):
        command = CMD[command]
    if isinstance(data, str):
        data = _h2b(data)
    frame = bytearray([flags & 0xFF, command & 0xFF])
    if command in _CUSTOM:
        frame.append(mfg & 0xFF)
    # In inventory mode bit 0x20 is the "number of slots" flag, not the Address
    # flag (they share the bit), and an inventory request carries no UID.
    if (flags & FLAG_ADDRESS) and not (flags & FLAG_INVENTORY):
        if uid is None:
            raise ValueError("FLAG_ADDRESS set but no uid given")
        frame += uid_to_wire(uid)
    frame += bytearray(data)
    return frame


def _addr_flags(uid, base=DEFAULT_FLAGS, option=False):
    "flags for a request: addressed if uid is given, with optional Option flag"
    flags = base
    if uid is not None:
        flags |= FLAG_ADDRESS
    if option:
        flags |= FLAG_OPTION
    return flags


# ---- ISO 15693 mandatory / optional command builders ----------------------
def inventory(afi=None, one_slot=True, extra_flags=0) -> bytearray:
    "Inventory (anticollision). one_slot=True -> single slot (needs a quiet field)."
    flags = DEFAULT_FLAGS | FLAG_INVENTORY | extra_flags
    if one_slot:
        flags |= FLAG_NBSLOTS_1
    data = bytearray()
    if afi is not None:
        flags |= FLAG_AFI
        data.append(afi & 0xFF)
    data.append(0x00)  # mask length 0 (no mask)
    return build(CMD["INVENTORY"], flags=flags, data=data)


def stay_quiet(uid) -> bytearray:
    "Stay Quiet - always addressed, no response."
    return build(CMD["STAY_QUIET"], flags=DEFAULT_FLAGS | FLAG_ADDRESS, uid=uid)


def read_single_block(block, uid=None, option=False) -> bytearray:
    "Read Single Block. option=True asks for the block security status byte too."
    return build(CMD["READ_SINGLE_BLOCK"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=bytearray([block & 0xFF]))


def write_single_block(block, data, uid=None, option=True) -> bytearray:
    "Write Single Block. Most tags want the Option flag set."
    payload = bytearray([block & 0xFF]) + (_h2b(data) if isinstance(data, str) else bytearray(data))
    return build(CMD["WRITE_SINGLE_BLOCK"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=payload)


def lock_block(block, uid=None, option=True) -> bytearray:
    "Lock Block (permanent)."
    return build(CMD["LOCK_BLOCK"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=bytearray([block & 0xFF]))


def read_multiple_blocks(first, count, uid=None, option=False) -> bytearray:
    "Read Multiple Blocks. count is the number of blocks (the on-air value is count-1)."
    return build(CMD["READ_MULTIPLE_BLOCKS"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=bytearray([first & 0xFF, (count - 1) & 0xFF]))


def write_multiple_blocks(first, count, data, uid=None, option=True) -> bytearray:
    "Write Multiple Blocks."
    payload = bytearray([first & 0xFF, (count - 1) & 0xFF]) + \
        (_h2b(data) if isinstance(data, str) else bytearray(data))
    return build(CMD["WRITE_MULTIPLE_BLOCKS"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=payload)


def select(uid) -> bytearray:
    "Select - put one card into the Selected state."
    return build(CMD["SELECT"], flags=DEFAULT_FLAGS | FLAG_ADDRESS, uid=uid)


def reset_to_ready(uid=None) -> bytearray:
    "Reset to Ready."
    return build(CMD["RESET_TO_READY"], flags=_addr_flags(uid), uid=uid)


def write_afi(afi, uid=None, option=True) -> bytearray:
    "Write AFI (Application Family Identifier)."
    return build(CMD["WRITE_AFI"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=bytearray([afi & 0xFF]))


def lock_afi(uid=None, option=True) -> bytearray:
    "Lock AFI."
    return build(CMD["LOCK_AFI"], flags=_addr_flags(uid, option=option), uid=uid)


def write_dsfid(dsfid, uid=None, option=True) -> bytearray:
    "Write DSFID (Data Storage Format IDentifier)."
    return build(CMD["WRITE_DSFID"], flags=_addr_flags(uid, option=option),
                 uid=uid, data=bytearray([dsfid & 0xFF]))


def lock_dsfid(uid=None, option=True) -> bytearray:
    "Lock DSFID."
    return build(CMD["LOCK_DSFID"], flags=_addr_flags(uid, option=option), uid=uid)


def get_system_information(uid=None) -> bytearray:
    "Get System Information (DSFID, AFI, memory size, IC reference)."
    return build(CMD["GET_SYSTEM_INFORMATION"], flags=_addr_flags(uid), uid=uid)


def get_multiple_block_security_status(first, count, uid=None) -> bytearray:
    "Get Multiple Block Security Status - the lock map for a range of blocks."
    return build(CMD["GET_MULTIPLE_BLOCK_SECURITY"], flags=_addr_flags(uid),
                 uid=uid, data=bytearray([first & 0xFF, (count - 1) & 0xFF]))


# ---- NXP ICODE custom command builders ------------------------------------
def custom(command, uid=None, data=b"", option=False, mfg=MFG_NXP) -> bytearray:
    "Generic NXP custom command builder (the long tail of the ICODE suite)."
    return build(command, flags=_addr_flags(uid, option=option), uid=uid,
                 data=data, mfg=mfg)


def set_eas(uid=None):
    "Set EAS - arm the Electronic Article Surveillance (anti-theft) bit."
    return custom(CMD["SET_EAS"], uid=uid)


def reset_eas(uid=None):
    "Reset EAS - disarm the anti-theft bit."
    return custom(CMD["RESET_EAS"], uid=uid)


def lock_eas(uid=None):
    "Lock EAS - make the EAS bit permanent."
    return custom(CMD["LOCK_EAS"], uid=uid)


def eas_alarm(uid=None):
    "EAS Alarm - returns the 32-byte EAS sequence if the EAS bit is set."
    return custom(CMD["EAS_ALARM"], uid=uid)


def write_eas_id(eas_id, uid=None):
    "Write EAS ID (2 bytes)."
    return custom(CMD["WRITE_EAS_ID"], uid=uid,
                  data=(_h2b(eas_id) if isinstance(eas_id, str) else bytearray(eas_id)))


def get_nxp_system_information(uid=None):
    "Get NXP System Information (protection pointer, config, ...)."
    return custom(CMD["GET_NXP_SYSTEM_INFORMATION"], uid=uid)


def get_random_number(uid=None):
    "Get Random Number - first step of the SLIX/SLIX2 password handshake."
    return custom(CMD["GET_RANDOM_NUMBER"], uid=uid)


def set_password(identifier, xor_password, uid=None):
    """Set Password. identifier: 1 byte (0x01 Read/Write, 0x02 Privacy,
    0x04 Destroy, 0x08 EAS/AFI). xor_password: the 4-byte password XORed with
    the (random||random) value from Get Random Number."""
    data = bytearray([identifier & 0xFF]) + \
        (_h2b(xor_password) if isinstance(xor_password, str) else bytearray(xor_password))
    return custom(CMD["SET_PASSWORD"], uid=uid, data=data)


def write_password(identifier, password, uid=None):
    "Write Password - permanently store a new password (needs a prior Set Password)."
    data = bytearray([identifier & 0xFF]) + \
        (_h2b(password) if isinstance(password, str) else bytearray(password))
    return custom(CMD["WRITE_PASSWORD"], uid=uid, data=data)


def lock_password(identifier, uid=None):
    "Lock Password - make a password permanent."
    return custom(CMD["LOCK_PASSWORD"], uid=uid, data=bytearray([identifier & 0xFF]))


def enable_privacy(uid=None):
    "Enable Privacy (SLIX2) - put the tag into privacy mode."
    return custom(CMD["ENABLE_PRIVACY"], uid=uid)


def destroy(uid=None):
    "Destroy (SLIX2) - permanently disable the tag. IRREVERSIBLE."
    return custom(CMD["DESTROY"], uid=uid)


def get_multiple_block_protection_status(first, count, uid=None):
    "Get Multiple Block Protection Status (NXP)."
    return custom(CMD["GET_MULTIPLE_BLOCK_PROTECTION"], uid=uid,
                  data=bytearray([first & 0xFF, (count - 1) & 0xFF]))


def read_signature(uid=None):
    "Read Signature - the IC's originality signature (32 bytes on ICODE SLIX2 / DNA)."
    return custom(CMD["READ_SIGNATURE"], uid=uid)


# ---------------------------------------------------------------------------
# response parsing
# ---------------------------------------------------------------------------
def check_response(resp_hex):
    """Split a response into (response_flags, payload_bytes). Raise ISO15693Error
    on an error response (response-flags bit0 set) or an empty reply. The CRC is
    assumed already stripped/validated by the transceive layer."""
    if not resp_hex:
        raise ISO15693Error("no response (card silent / not in field)")
    data = _h2b(resp_hex) if isinstance(resp_hex, str) else bytearray(resp_hex)
    if len(data) < 1:
        raise ISO15693Error("short response")
    rflags = data[0]
    if rflags & 0x01:  # error flag
        code = data[1] if len(data) > 1 else 0x0F
        raise ISO15693Error("card error 0x%02X: %s" %
                            (code, ERRORS.get(code, "reserved/IC-specific")))
    return rflags, data[1:]


def parse_system_information(resp_hex) -> dict:
    "Parse a Get System Information response into a dict."
    _flags, body = check_response(resp_hex)
    if len(body) < 9:
        raise ISO15693Error("system information response too short")
    info = {}
    info_flags = body[0]
    info["info_flags"] = info_flags
    info["uid"] = uid_from_wire(body[1:9])
    pos = 9
    if info_flags & 0x01 and pos < len(body):      # DSFID present
        info["dsfid"] = body[pos]; pos += 1
    if info_flags & 0x02 and pos < len(body):      # AFI present
        info["afi"] = body[pos]; pos += 1
    if info_flags & 0x04 and pos + 1 < len(body):  # memory size (2 bytes)
        info["blocks"] = body[pos] + 1             # number of blocks (stored as n-1)
        info["block_size"] = (body[pos + 1] & 0x1F) + 1
        pos += 2
    if info_flags & 0x08 and pos < len(body):      # IC reference
        info["ic_reference"] = body[pos]; pos += 1
    return info


def parse_block_security_status(resp_hex, first=0) -> list:
    """Parse Get Multiple Block Security Status -> list of (block, status_byte).
    status bit0 = locked; other bits are IC-specific."""
    _flags, body = check_response(resp_hex)
    return [(first + i, status) for i, status in enumerate(body)]


def parse_read_block(resp_hex, option=False):
    """Parse a Read (Single/Multiple) Block response -> (data_bytes, [status...]).
    With option=True each block is preceded by its security-status byte."""
    _flags, body = check_response(resp_hex)
    if not option:
        return bytes(body), []
    # option set: responses are status,data,status,data,... but the block size is
    # not known here, so the caller that used option=True on READ_MULTIPLE must
    # know it. For a single block we can't split without the size either, so just
    # return the raw body and let the caller interpret.
    return bytes(body), []


def parse_signature(resp_hex) -> bytes:
    "Parse Read Signature -> the raw signature bytes (32 on ICODE SLIX2/DNA)."
    _flags, body = check_response(resp_hex)
    return bytes(body)


# ---------------------------------------------------------------------------
# NXP ICODE originality-signature verification (ECDSA over secp128r1)
#
# ICODE SLIX2 / ICODE DNA / ICODE 3 return a 32-byte originality signature to
# the READ SIGNATURE (0xBD) custom command: an ECDSA (secp128r1) signature r||s
# over the 8-byte UID, made with an NXP private key. Verifying it against NXP's
# public key is the genuine anti-clone check. pycryptodome has no secp128r1, so
# this is a small self-contained verifier (no third-party crypto lib, matching
# passiveauth.py's philosophy). Public keys + the UID/hash/reversal combinations
# to try come from the Proxmark3 originality table (client/src/crypto).
# ---------------------------------------------------------------------------
# secp128r1 domain parameters (SEC 2 v2)
_P128 = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF
_A128 = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFC
_N128 = 0xFFFFFFFE0000000075A30D1B9038A115
_G128 = (0x161FF7528B899B2D0C28607CA52C5B86, 0xCF5AC8395BAFEB13C02DA292DDED7A83)

# PK_15 public keys (uncompressed points 0x04||X||Y) that sign ISO 15693
# originality signatures.
ORIGINALITY_KEYS_15693 = {
    "NXP ICODE DNA, ICODE 3, ICODE SLIX2":
        "048878A2A2D3EEC336B4F261A082BD71F9BE11C4E2E896648B32EFA59CEA6E59F0",
    "NXP NTAG 5 link, NTAG 5 boost":
        "04494E1A386D3D3CFE3DC10E5DE68A499B1C202DB5B132393E89ED19FE5BE8BC61",
    "VivoKey Spark1":
        "04D64BB732C0D214E7EC580736ACF847284B502C25C0F7F2FA86AACE1DADA4387A",
}


def _ec_add(p, q):
    "affine point addition on secp128r1 (None == point at infinity)"
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P128 == 0:
        return None
    if p == q:
        m = (3 * x1 * x1 + _A128) * pow(2 * y1, -1, _P128) % _P128
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, _P128) % _P128
    x3 = (m * m - x1 - x2) % _P128
    return (x3, (m * (x1 - x3) - y1) % _P128)


def _ec_mul(k, p):
    "double-and-add scalar multiplication"
    r = None
    while k:
        if k & 1:
            r = _ec_add(r, p)
        p = _ec_add(p, p)
        k >>= 1
    return r


def _pubkey_point(pub_hex):
    b = _h2b(pub_hex)
    if len(b) != 33 or b[0] != 0x04:
        raise ValueError("expected a 33-byte uncompressed secp128r1 point")
    return (int.from_bytes(b[1:17], "big"), int.from_bytes(b[17:33], "big"))


def _ecdsa_verify_p128(pub_pt, msg, r, s):
    "ECDSA verify over secp128r1. msg is the digest bytes (leftmost 128 bits used)."
    if not (1 <= r < _N128 and 1 <= s < _N128):
        return False
    e = int.from_bytes(msg[:16], "big")   # derive_mpi: first min(len,16) bytes, big-endian
    w = pow(s, -1, _N128)
    pt = _ec_add(_ec_mul((e * w) % _N128, _G128), _ec_mul((r * w) % _N128, pub_pt))
    if pt is None:
        return False
    return pt[0] % _N128 == r


def verify_originality(uid_hex, signature) -> dict:
    """Verify an ICODE originality signature against NXP's public keys.

    Tries each PK_15 key with the UID/signature plain and byte-reversed, and the
    message plain and SHA-256'd (the four combinations the Proxmark3 tries).
    Returns {'valid': True, 'key_name': ..., 'params': ...} on the first match,
    else {'valid': False}."""
    import hashlib
    sig = _h2b(signature) if isinstance(signature, str) else bytearray(signature)
    uid = _h2b(uid_hex)
    if len(sig) < 32 or not any(sig):
        return {"valid": False}
    keys = {name: _pubkey_point(h) for name, h in ORIGINALITY_KEYS_15693.items()}
    # uid_hex is display order (MSByte first, E004...); NXP usually signs the UID
    # as transmitted (wire / LSByte order), so try the UID both ways, the
    # signature both ways, and the message plain and SHA-256'd - independently.
    for uid_rev in (False, True):
        u = bytes(uid[::-1] if uid_rev else uid)
        for sig_rev in (False, True):
            sg = sig[::-1] if sig_rev else sig
            r = int.from_bytes(sg[:16], "big")
            s = int.from_bytes(sg[16:32], "big")
            for use_sha in (False, True):
                msg = hashlib.sha256(u).digest() if use_sha else u
                for name, pt in keys.items():
                    if _ecdsa_verify_p128(pt, msg, r, s):
                        return {"valid": True, "key_name": name,
                                "params": "UID %s, signature %s, %s" % (
                                    "wire-order" if uid_rev else "display-order",
                                    "reversed" if sig_rev else "as-read",
                                    "SHA-256" if use_sha else "no hash")}
    return {"valid": False}


def describe_flags(flags, inventory_mode=False) -> str:
    "Human-readable decode of a request-flags byte (for the CLI / debug)."
    out = []
    out.append("high data rate" if flags & FLAG_DATARATE else "low data rate")
    out.append("dual sub-carrier" if flags & FLAG_SUBCARRIER else "single sub-carrier")
    if flags & FLAG_PROTOCOL_EXT:
        out.append("protocol extension")
    if flags & FLAG_INVENTORY:
        out.append("inventory")
        if flags & FLAG_AFI:
            out.append("AFI")
        out.append("1 slot" if flags & FLAG_NBSLOTS_1 else "16 slots")
    else:
        if flags & FLAG_SELECT:
            out.append("select")
        if flags & FLAG_ADDRESS:
            out.append("addressed")
    if flags & FLAG_OPTION:
        out.append("option")
    return ", ".join(out)


# ---------------------------------------------------------------------------
# high-level driver: builds a frame, transceives via the card, parses the reply
# ---------------------------------------------------------------------------
class ISO15693:
    """Convenience wrapper binding the builders/parsers to a live reader.

    ``card`` must implement ``iso15693_transceive(frame_hex, crc=True,
    keepfield=False) -> response_hex_or_None`` (see RFIDIOt.py). ``uid`` (display
    order) is remembered so subsequent calls can be addressed; pass uid=None to
    a method to force a non-addressed request."""

    def __init__(self, card, uid=None, debug=False):
        self.card = card
        self.uid = uid
        self.debug = debug

    def _ensure_uid(self, uid=None):
        "UID to address with: the given one, the remembered one, or inventory for it."
        u = uid or self.uid
        if not u:
            u = self.inventory()
        return u

    def _xcv(self, frame, keepfield=False):
        hexframe = _b2h(frame)
        if self.debug:
            print("  15693 >> %s  (%s)" % (hexframe, describe_flags(frame[0])))
        resp = self.card.iso15693_transceive(hexframe, crc=True, keepfield=keepfield)
        if self.debug:
            print("  15693 << %s" % (resp if resp else "(no response)"))
        return resp

    # -- discovery --
    def inventory(self, afi=None):
        "Return the first UID seen (display order), or None."
        resp = self._xcv(inventory(afi=afi))
        _flags, body = check_response(resp)
        # inventory response: DSFID (1) + UID (8)
        if len(body) < 9:
            raise ISO15693Error("short inventory response")
        self.uid = uid_from_wire(body[1:9])
        return self.uid

    def system_information(self, uid=None):
        return parse_system_information(self._xcv(get_system_information(uid or self.uid)))

    def block_security_status(self, first, count, uid=None):
        resp = self._xcv(get_multiple_block_security_status(first, count, uid or self.uid))
        return parse_block_security_status(resp, first)

    # -- memory --
    def read_block(self, block, uid=None, option=False):
        resp = self._xcv(read_single_block(block, uid or self.uid, option=option))
        data, _ = parse_read_block(resp, option=option)
        return data

    def write_block(self, block, data, uid=None, option=True):
        # Writes are ADDRESSED (many ICODE tags, incl. this SLIX2, ignore an
        # unaddressed write): use the given/remembered UID, or inventory for one.
        check_response(self._xcv(write_single_block(block, data, self._ensure_uid(uid), option=option)))
        return True

    def lock_block(self, block, uid=None):
        check_response(self._xcv(lock_block(block, self._ensure_uid(uid))))
        return True

    # -- AFI / DSFID --
    def write_afi(self, afi, uid=None):
        check_response(self._xcv(write_afi(afi, self._ensure_uid(uid)))); return True

    def write_dsfid(self, dsfid, uid=None):
        check_response(self._xcv(write_dsfid(dsfid, self._ensure_uid(uid)))); return True

    # -- ICODE EAS --
    def set_eas(self, uid=None):
        check_response(self._xcv(set_eas(self._ensure_uid(uid)))); return True

    def reset_eas(self, uid=None):
        check_response(self._xcv(reset_eas(self._ensure_uid(uid)))); return True

    def eas_alarm(self, uid=None):
        "Return the EAS sequence bytes if the EAS bit is set, else raise."
        _flags, body = check_response(self._xcv(eas_alarm(uid or self.uid)))
        return bytes(body)

    # -- originality --
    def read_signature(self, uid=None):
        return parse_signature(self._xcv(read_signature(uid or self.uid)))


# ---------------------------------------------------------------------------
# offline self-test - no hardware. Exercises the CRC and the frame builders
# against known vectors so the protocol layer can be checked on any machine.
# ---------------------------------------------------------------------------
def selftest(verbose=True) -> bool:
    ok = True

    def check(label, got, want):
        nonlocal ok
        good = got == want
        ok = ok and good
        if verbose or not good:
            print("  [%s] %-34s got %s want %s" %
                  ("OK" if good else "!!", label, got, want))

    # The ISO 15693 CRC is CRC-16/X-25 (poly 0x1021, init 0xFFFF, refin/refout,
    # xorout 0xFFFF). Authoritative check value for ASCII "123456789" is 0x906E,
    # transmitted LSByte first as 6E 90.
    check("crc check value", _b2h(crc15693(b"123456789")), "6E90")
    # Residue property: CRC computed over data+CRC is the X-25 residue 0xF0B8,
    # so crc_ok() must accept a correctly appended frame.
    _f = get_system_information()
    check("crc round trip", crc_ok(_f + crc15693(_f)), True)

    # UID wire-order round trip
    check("uid wire order", _b2h(uid_to_wire("E004010822A02035")), "3520A0220801 04E0".replace(" ", ""))
    check("uid from wire", uid_from_wire(_h2b("3520A0220801 04E0")), "E004010822A02035")

    # Get System Information, non-addressed, high data rate
    check("GetSysInfo frame", _b2h(get_system_information()), "022B")
    # Get System Information, addressed
    check("GetSysInfo addr", _b2h(get_system_information("E004010822A02035")),
          "222B" + "3520A0220801" + "04E0")
    # Read Single Block 0, non-addressed
    check("ReadBlock 0", _b2h(read_single_block(0)), "022000")
    # Inventory, 1 slot, high data rate (flags 0x26), mask len 0
    check("Inventory", _b2h(inventory()), "260100")
    # Custom: EAS Alarm, non-addressed -> flags, cmd, mfg
    check("EAS alarm", _b2h(eas_alarm()), "02A504")
    # Custom addressed: Read Signature
    check("ReadSig addr", _b2h(read_signature("E004010822A02035")),
          "22BD04" + "3520A0220801" + "04E0")

    # response parsing: a Get System Information reply (flags 00, info 0F, UID,
    # DSFID 00, AFI 00, 27 blocks of 4 bytes -> 1B 03, IC ref 01)
    sysresp = "00" + "0F" + "3520A0220801 04E0".replace(" ", "") + "00" + "00" + "1B03" + "01"
    info = parse_system_information(sysresp)
    check("parse uid", info["uid"], "E004010822A02035")
    check("parse blocks", str(info.get("blocks")), "28")
    check("parse blocksize", str(info.get("block_size")), "4")

    # error response decoding
    try:
        check_response("0103")  # error flag set, code 0x03
        check("error raised", "no", "yes")
    except ISO15693Error as e:
        check("error decoded", "0x03" in str(e), True)

    # originality signature verification - a real ICODE SLIX2 (UID + 32-byte
    # READ SIGNATURE response), known-good against NXP's public key.
    _o = verify_originality(
        "E004010822A02035",
        "D24206955638224AFE5DF5C039DDAEBDFB961E318AB05FEDB2D938CA9D8D4B16")
    check("originality genuine", _o.get("valid"), True)
    check("originality key", _o.get("key_name"), "NXP ICODE DNA, ICODE 3, ICODE SLIX2")
    check("originality tampered",
          verify_originality("E004010822A02035", "FF" + "00" * 31).get("valid"), False)

    print("iso15693 selftest:", "PASS" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(0 if selftest() else 1)
