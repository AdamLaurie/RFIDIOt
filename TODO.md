# RFIDIOt python3 branch - TODO

Carried over from the 2026-09-14 session (also recorded in Claude memory).
Everything else from that session is done and pushed to `origin/python3`.

## 1. DESFire support in rfidiot-cli (branch `desfire`)
`rfidiot-cli` now has a **DESFIRE** command group (native commands over the ISO 7816
wrapping, chaining 91AF), working on any APDU reader and through `relayuid`:
- **[DONE, hw-verified on the test card]** VERSION, AIDS, DFNAMES, FREEMEM, SELECT,
  KEYSETTINGS, KEYVERSION, FILEIDS, FILESETTINGS (decoded), GETVALUE, READ, RECORDS,
  and a generic CMD `<ins> <data>` escape.
- **AUTH - all three schemes, hw-verified on a legacy-keyed EV1 card** (`AUTH [SCHEME] <keyno>
  <key> [<iv>]`, SCHEME = AES (default) | LEGACY/DES/3DES | ISO):
  - **LEGACY (0x0A)** DES / 2K3DES / 3K3DES - the legacy "inverted" CBC (encipher =
    block-decrypt, decipher = block-encrypt), **IV reset to 0 per message**. Verified
    `AUTH DES 0 0` and `AUTH LEGACY 0 0` -> 9100, RndA' verified, session key derived.
  - **ISO (0x1A)** 2K3DES / 3K3DES - standard CBC (IV chains, like AES; **token IV = the
    LAST block of the challenge** - ek[-8:], which == ek for a 1-block 2K3DES challenge
    but is block 2 of a 16-byte 3K3DES challenge; getting this wrong gave 9100 with a
    RndA' mismatch on 3K3DES only). Verified `AUTH ISO 0 0` (2K3DES) and a 3K3DES app
    (24-byte key) -> 9100, RndA' verified.
  - **AES (0xAA)** - standard CBC, response IV optional (AUTO=ek(RndB) | ZERO | 32 hex).
    **Now hw-verified**: created an AES application (`CREATEAPP <aid> 0F 81`) and
    `AUTH AES 0 0` -> 9100, RndA' verified, AES session key derived. (On the DES-keyed
    PICC master, AES correctly returns 91AE.)
  - (3)DES built from single-DES ECB blocks (NIST SP800-67 EDE) so **weak/all-zero keys
    work** - pycryptodome's DES3 rejects degenerate keys, single DES allows them. The CBC
    ops follow libfreefare: RECEIVE always block-DECRYPT; SEND block-DECRYPT for legacy,
    block-ENCRYPT for standard/ISO. (The all-zero key hid a receive-op bug - E0=D0 - until
    a non-zero key was tested; now fixed.) Session-key composition matches libfreefare
    (DES RndA[0:4]+RndB[0:4]; 2K3DES +RndA[4:8]+RndB[4:8]; 3K3DES strided; AES halves).
  - **[DONE] genuine non-zero + true 2K3DES (K1!=K2) auth hw-verified** via ChangeKey
    (below): set master to `00112233445566778899AABBCCDDEEFF`, then `AUTH LEGACY 0 <nk>`
    and `AUTH ISO 0 <nk>` -> 9100 with RndA' verified; `AUTH DES` on the wrong 8 bytes
    correctly 91AE. Card restored to all-zero afterwards.
- **[DONE] CHANGEKEY (0xC4), legacy (3)DES** `CHANGEKEY <keyno> <newkey>` (same key as
  the active session): plaintext = NewKey || CRC16(NewKey) (ISO-14443-A CRC), zero-padded,
  enciphered under the **session key** (legacy inverted CBC, IV=0). hw-verified both ways
  (all-zero <-> non-zero) on the EV1.
  **Key finding**: the secure-messaging session length must match the card's *actual*
  master key type - this card treats the all-zero factory key as **single DES** (8-byte
  session, so `AUTH DES`), while a K1!=K2 16-byte key is **2K3DES** (16-byte session,
  `AUTH LEGACY`/`ISO`). Authenticating all-zero with the wrong scheme still returns 9100
  (handshake is key-length-agnostic for all-zero) but yields a session the card won't
  accept for ChangeKey (911E). Only same-key change is implemented; different-key change
  (XOR with old key + second CRC) and AES/EV1 ChangeKey are TODO.
- **[DONE] run-level session carry**: `DESFire_Session` at module scope (next to
  `Mifare_Key`) holds the session key, type, auth'd key number, selected AID, running
  IV and command counter. SELECT (app change) and a new/failed AUTH reset it;
  `DESFIRE SESSION` prints it. Verified on hardware that state set by SELECT/AUTH is
  read back by a later command in the same run.
- **[DONE] AES-CMAC primitive** (`aes_cmac`, RFC 4493 / SP 800-38B) - unit-tested
  against all four RFC 4493 vectors. Not yet wired into command comms (next item).
- **[DONE] legacy session comms - all three modes**, auto-selected from each file's
  GetFileSettings comm byte and wrapped under the session key:
  - **plain** (00): as-is.
  - **MACed** (01): 4-byte legacy CBC-MAC (standard-CBC-encrypt, session key, IV=0; MAC =
    first 4 bytes of the final block) appended on send, verified+stripped on receive.
  - **enciphered** (03): send = E(data || CRC16(data) || zero-pad) via the inverted CBC;
    receive = decipher then locate+verify CRC16 by low->high search (the all-zero tail
    rules out early false matches). Only the data payload is wrapped; the fileno/offset/
    length header stays plain.
  `df_legacy_encipher` / `df_legacy_decipher` / `df_legacy_mac` + `df_send`/`df_recv`.
- **[DONE] modifying commands, hw-verified on the EV1** (full lifecycle, all comm modes):
  CREATEAPP/DELETEAPP, CREATEFILE (std data), CREATEBACKUP, CREATEVALUE, CREATERECORD
  (linear/cyclic), DELETEFILE, WRITE/READ, WRITEREC/RECORDS, CREDIT/DEBIT, LIMITEDCREDIT,
  COMMIT/ABORT, CLEARREC, CHANGEKEY (same- AND different-key), CHANGEKEYSETTINGS,
  CHANGEFILESETTINGS, SETCONFIG, GETCARDUID, FORMAT. Verified: app with plain/MACed/
  enciphered std-data files (write+read round-trip, MAC & CRC checked); **backup file
  transactional rollback** (WRITE+COMMIT persists, WRITE+ABORT reverts); value file
  credit/debit/limited-credit/commit/getvalue; linear record file; different-key ChangeKey
  (change key 1 authed as key 0, then AUTH key 1 verified); ChangeKeySettings (0F->0D);
  ChangeFileSettings (comm plain->MACed). NB on EV1, DeleteApplication does NOT reclaim
  memory - only FormatPICC does.
  **Re-verified with a genuine non-zero K1!=K2 2K3DES session** (not just the degenerate
  all-zero key): changed an app master to 00112233445566778899AABBCCDDEEFF and under that
  session ran enciphered + MACed file R/W, enciphered backup rollback, enciphered value
  file credit/debit/limited-credit, ChangeFileSettings, ChangeKeySettings and different-key
  ChangeKey - all 9100 with correct data/MAC/CRC, so the legacy comms are exercised with
  real (non-degenerate) 3DES.
- **[DONE] EV1 "new" secure messaging** (AES 0xAA and ISO 0x1A sessions): AES-CMAC / 3DES-
  CMAC chained from and updating the session IV; plain/MACed via CMAC, enciphered via CRC32
  + CBC; ChangeKey (CRC32, AES key-version byte, different-key XOR + 2nd CRC32). df_apdu is
  CMAC-aware; df_send/df_read/df_recv dispatch legacy vs new SM. **hw-verified**: non-zero
  AES (ChangeKey -> re-auth -> enciphered/MACed/plain file R/W, value credit/debit/limited-
  credit, backup rollback, ChangeFileSettings, ChangeKeySettings, different-key ChangeKey)
  and non-zero 3K3DES (ISO ChangeKey -> re-auth -> enciphered file). So DES, 2K3DES, 3K3DES
  and AES are all exercised non-zero across the command set.
  - **[DONE/CORRECT] error handling**: per the DESFire EV1 spec, any error status (!= 00,
    != AF) **invalidates the authentication** - "the session key is no longer valid and so
    a CMAC must not be calculated" (hack.cert.pl DESFire EV1 doc; NXP say the same for
    DESFire Light). So we drop the session on error and require re-AUTH - this is the
    card's own behaviour, not a workaround. (Earlier thought a lost CMAC IV; it's by design.)
- **[DONE] EV1 ISO 7816-4 file access + misc**, hw-verified on the EV1:
  - CREATEAPPISO / CREATEFILEISO (2-byte ISO FIDs + DF name; sets KeySettings2 bit 0x20 so
    files can carry ISO FIDs). DFNAMES / ISOFILEIDS now return real entries.
  - ISO commands (CLA 00): ISOSELECT (by EF FID), ISOSELECTDF (by DF name), ISOREAD (B0),
    ISOUPDATE (D6) - round-trip verified ("HelloISO" written/read via ISO 7816).
  - SETCONFIG also covers set_default_key (opt 01, verified 9100 with 24-byte key + non-zero
    version) and set_ats (opt 02, same mechanism; not fired - it rewrites the ATS).
  - READSIG (0x3C) implemented; this early EV1 firmware (SW 1.03) returns 911C (unsupported).
  - GetVersion generation decode fixed: 0x00 D40, 0x01 EV1, 0x12 EV2, 0x33 EV3.
  **So the EV1 feature set is complete.** Remaining DESFire work is EV2/EV3 - see section 19.
- Test cards on hand:
  - **EV1 (legacy DES keys)** UID `047E30F9B61E80` (plus a sibling `047D48F9B61E80` from the
    same batch), HW major `0x01`, 2K, SW 1.3, **DES/3DES** master
    key (all-zero factory). All four auth schemes (DES/2K3DES via 0x0A, 2K3DES/3K3DES via
    0x1A, AES via an AES app), ChangeKey (same + different key), the full file/app
    lifecycle in all three comm modes, transactional rollback, and SetConfiguration all
    verified against it. **Now permanently in random-UID mode** (SETCONFIG 00 02 demo) -
    anticollision returns changing `80..` UIDs (DESFire bug: emits 0x80 not ISO's 0x08;
    see section 18), real UID via GETCARDUID. Its original app `543249` was FormatPICC'd (card was
    full); left clean/empty, PICC key all-zero.
  - EV2 UID `044E32AA571290`, HW major `0x12`, 4K, **AES** master key (v `2F`), app
    `F53630` (auth required for file/key ops). (An **EV1** is coming next to exercise AES
    + the EV1 secure-messaging session.)

## 2. Finish the Py3 typing sweep (untested tools)
True-division `/` -> `//` (float used as index / length / APDU-Lc):
- `transit.py` L99-101, `fdxbnum.py` L103-104
- `pn532emulate.py` L126/132, `pn532mitm.py` L291/297
- `jcopsetatrhist.py` L61/62/74

`ord()`/`chr()`-on-bytes and bytearray issues:
- `jcoptool.py` L149 (`ord(bytearray)` -> `[0]`), L160 (`manufacturers[bytearray]`
  is unhashable), L156/159 (`ToBinary(...)` printed via `%s` shows bytearray repr).
  Also: needs the `pyasn1` module (add to requirements); and its RFID-style
  `card.select()` (FF CA UID) fails on contact T=0 JavaCards ("No RFID card
  present" then a failed transmit) - it should skip the RFID select for PC/SC
  contact cards. Verified a JCOP card (CPLC/9F7F readable, T=0) now talks to the
  library after the T=0 PCSC protocol fix, but jcoptool's flow still needs the
  above. (openssl/pyasn1 are only needed by jcoptool.)
- `pn532mitm.py` `send_data`/`recv_data` need socket bytes (encode on send, decode
  on recv); also the `data` -> `cdata` bug in `send_data`
- `Run_Test.py` L188 is already guarded - no fix needed

See `docs/python3-typing-audit.md` for the full list. These are serial/socket
paths that can't be hardware-tested with the current SCL3711 (libnfc) setup.

## 3. Hardware-verify (need specific cards/readers)
- MIFARE Classic `CLONE`/`WRITE` in `rfidiot-cli.py` - needs a MIFARE Classic 1k card
- `hidprox.py` H10301/H10302 decode - needs an HID Prox card via PC/SC

## 4. Grow the ChAP EMV CA key table (as cards appear)
- `ChAP.py` `CA_PUBLIC_KEYS` now holds 26 production keys across 8 schemes (Visa,
  Mastercard, Amex, CB, JCB, Discover, UnionPay, RuPay), imported from a terminal
  capkeys.cfg and each verified against its EMVCo CAPK checksum
  SHA1(RID|index|modulus|exp). Verified live so far: Visa 08/09, MC 05/06, Amex
  0F/10. Add more when a card needs them: a terminal capkeys.cfg (RID/CAPKI/EXP/
  HASH + modulus hex block), e.g. paypalobjects miura capkeys.cfg, is a good
  structured source - fetch with curl + a browser UA, then checksum-verify.
  each new key is checked against the published EMVCo CAPK checksum
  SHA1(RID|index|modulus|exp) before adding, and self-validates via the `6A..BC`
  + SHA-1 cert recovery when used.
- Companion/alias AIDs (e.g. LINK `A000000029`) have no CA keys of their own - their
  certs are signed by the primary scheme's CA. [DONE] recover_certificates() now
  falls back to searching CA keys of the same index across all RIDs and uses
  whichever validates the Issuer cert (6A..BC + hash, so a false match is
  impossible). Confirmed: a card's LINK app verifies under the Mastercard CA.

## 5. ChAP.py feature enhancements (implement in order)
Survey of what ChAP.py could do that it doesn't yet. Work these one at a time,
top to bottom.

**[FIXED 2026-10-24, ChAP v3.1c]** the PSE record-reading loop (`ChAP.py` ~1963) only processed a
record when the card answered READ RECORD (Le=00) with `6Cxx` (wrong-length retry); a card that
returns the record data directly with `9000` was skipped, so PSE-advertised AIDs were missed (ChAP
fell back to its built-in AID list). Now also processes a direct `9000`+data response (and skips
empty-AID entries). Verified on the Elatec TWN4 (`ChAP.py -r ccid:003:091 -c`): a Debit Mastercard's
PSE records parse directly (`AID found a0000000041010`) and the full read + cert chain
(CA 1984 -> Issuer 1408 -> ICC 1024) completes. First seen on a contactless Visa Debit (1FD24605).

1. **[DONE] Live card authentication (complete what `-c` starts).** `-c` now runs,
   after the cert chain, SDA + DDA/fDDA against the recovered keys:
   - **SDA** - `verify_sda()` recovers Signed Static Application Data (tag 93)
     against the recovered Issuer key, rebuilding the authenticated static data
     from the AFL offline records (SFI<=10 template-stripping rule) + the 9F4A tag
     list's AIP. VERIFIED live on an SDA-only HDFC Bank Visa (Visa CA idx 08).
   - **DDA (contact)** - `verify_dda()` sends INTERNAL AUTHENTICATE with a random
     UN via the DDOL (9F49), recovers 9F4B, verifies. VERIFIED on Visa + Amex.
   - **fDDA (contactless)** - verifies the 9F4B returned inline in the GPO. The
     Visa qVSDC hash covers UN || Amount (9F02) || Currency (5F2A) || Card
     Authentication Related Data (9F69). VERIFIED on a contactless Visa.
   Also fixed two general bugs: the GPO template body offset for long (>127-byte)
   BER lengths, and storing the AIP from a Format-1 GPO into EMVData[0x82].
2. **[DONE] Transaction log reading.** `read_transaction_log()` follows Log Entry
   (9F4D) -> SFI + count, reads the Log Format (9F4F) DOL, READ RECORDs the log SFI
   and decodes each entry (amount, currency, date, time, ATC, txn type, country via
   format_log_field). VERIFIED on a Debit Mastercard - decoded its real purchase
   history. Also added tags 9F21/9F27/9F4E to TAGS so the log labels cleanly.
3. **[DONE] Fill in the tag dictionary.** Added, with names verified against public
   EMV tag references (EFTLab/emvlab): 9F21 (Transaction Time), 9F27 (Cryptogram
   Information Data), 9F4E (Merchant Name and Location), 9F10 (Issuer Application
   Data), 9F0A (Application Selection Registered Proprietary Data), 9F5A (Application
   Program Identifier), 9F6C (Card Transaction Qualifiers), 9F6E (Form Factor
   Indicator / Third Party Data), 9F69 (Card Authentication Related Data), 9F7C
   (Customer Exclusive Data). Deliberately left as hex: DF3E (issuer-proprietary
   DFxx), 9F52 and 9F65 (conflicting cross-scheme/version definitions - a wrong name
   is worse than hex).
4. **[DONE] Bug: 0x9F66 was mislabeled** "Card Production Life Cycle" (that's 9F7F) -
   corrected to **Terminal Transaction Qualifiers (TTQ)**.
5. **[DONE] Decode Track 2 into fields** - decode_track2() splits the Track 2
   Equivalent (tag 57) into PAN / expiry / service code / discretionary, and
   decode_service_code() expands the 3-digit service code (ISO 7813). decode_cid()
   decodes 9F27 CID bits (AAC/TC/ARQC + CDA) in the TLV path, and the log shows the
   type inline, e.g. "40 (TC)". Verified live on Visa/Mastercard + unit-tested.
6. **[DONE] GENERATE AC + CDA verification** (opt-in, intrusive). `-g` sends GENERATE
   AC (ARQC + CDA requested) built from the CDOL1 with a random UN, decodes the
   response (CID/ATC/cryptogram) and verifies the returned Signed Dynamic
   Application Data (9F4B) against the recovered ICC key via _verify_sdad. This
   completes offline-auth coverage for CDA cards (the common modern type). Behind an
   explicit flag with an ATC-increment warning. VERIFIED live on a CDA Debit
   Mastercard - so SDA/DDA/fDDA/CDA are all hardware-verified now.
7. **[DONE] Enciphered offline PIN** - `-E` sends the offline PIN as RSA-enciphered
   under the recovered ICC public key (verify_pin_enciphered): GET CHALLENGE, build
   7F || PIN-block || ICC-UN || random-pad to the ICC key length, encipher, VERIFY
   with P2=0x88. Implies -c; opt-in with a PIN-Try-Counter warning. Unit-tested
   (block layout + message < modulus); live VERIFY left for the user to run with a
   real PIN (a wrong PIN can block the card).

Lower priority:
- JSON/structured output (library already has a `-j` Json global ChAP ignores).
- Final one-line card summary (scheme, masked PAN, expiry, cardholder, CVMs, auth
  result).
- Load `CA_PUBLIC_KEYS` from an external file instead of editing source (ties into #4
  above).

## 6. Add Proxmark3 (pm3) as a supported reader
Deferred until after the command-line tools have all been exercised and verified
over PC/SC and libnfc - do that pass first, then come back to this.

Approach: **drive the Iceman/RRG pm3 client** (not the native wire protocol). The
Iceman fork ships a `pm3` Python module - `p = pm3.pm3(); p.console("hf 14a apdu -s
<hex>"); p.grabbed_output` - so we issue client commands and parse the text output.
`hf 14a apdu` is exactly the ISO-7816 transceive the APDU tools (EMV/ePassport/JCOP)
need, so that path lights up first; add MIFARE (`hf mf`) and LF (`lf ...`) after.

Integration surface (mirrors the libnfc branches):
- new `READER_PM3` constant in `RFIDIOt.py`; a `READER_PM3` branch in the ~10 methods
  libnfc touches: `__init__`, `info`, `reset`, `select`, `hsselect`, `send_apdu`,
  `login`, `readblock`, `readMIFAREblock`, `shutdown`.
- new `rfidiot/pypm3.py` support module (the pm3-client analog of `pynfc.py`):
  open/close the client, select 14443A (UID/ATQA/SAK), APDU transceive, later MIFARE.
- option wiring in `rfidiot/__init__.py` (a `-R READER_PM3` / device option, mirroring
  the `-f` libnfc handler).

Caveats: client console output is version-sensitive (pin to one Iceman release and
parse defensively); higher latency than a native transceive; needs the Iceman client
built with Python support on the host. Minimum viable = 14443A select + APDU, which
is enough for ChAP/mrpkey/rfidiot-cli over the pm3.

## 7. Work through the open GitHub issues until they're all closed
Ongoing housekeeping: on a regular basis, pick up
<https://github.com/AdamLaurie/RFIDIOt/issues> and clear issues until the list is
empty. For each: reproduce or verify against `master`, then fix-and-close,
close-as-resolved/obsolete (with a comment explaining why and inviting a reopen),
or close-as-wontfix. Use `gh issue list/view/comment/close`.

Closed in the 2026-10-07 session: #11 (Corrected-MRZ check digits, fixed), #12
(pynfc timeout - `-t 0` = infinite), #13 (libnfc 1.7.0, obsolete -> 1.8), #21
(`.ser` AttributeError, silent-init path removed), #25 (`smartcard` NameError,
guarded import), #40 (Py3 switch, done).

Closed in the 2026-10-08 session: #49 (ACR122 emulate IndexError in
`acs_transmit_apdu` - guard short/empty SCardControl response -> clean SW 6300),
#23 (ACR122U "Failed to control" with no card - a libccid CCID-escape config
requirement; made the hint Linux-aware), #35 (import-time exit - `rfidiot.card`
is now lazy via PEP 562, so `import rfidiot` has no hardware side effect), #46
(cannot-reproduce; pcscd saw 0 readers = host driver/daemon issue, not RFIDIOt),
#16 (usage: a libnfc PN533 reader needs `-R READER_LIBNFC`/`-f`, not PC/SC).

Remaining are mostly hardware-specific (ACR122 reader support #30, serial
readers, specific tags: NTAG213 #24, iClass #28), writeblock gaps (#20/#26 - libnfc
writeblock not implemented), and meta/feature requests (PyPI #22, examples dir #8,
license #14, Windows #39, nfckey #47, acg.de gone #18). Tackle the hardware ones
when the matching reader/card is to hand; the writeblock gaps tie into section 3;
the meta ones can be done anytime.

## 8. DemoTag deprecation follow-up
`demotag.py` is now marked **DEPRECATED** (v3.0a): the IAIK TUG DemoTag is
long-obsolete research hardware and `READER_DEMOTAG` is only vestigially wired in
- it is defined as a constant (`RFIDIOt.py:244`) but has no `reset`/`version`/
`info`/`select`/`send_apdu` branch, so the reader type is effectively a no-op. Open
question: fully remove the `READER_DEMOTAG` path (the constant, the `-R` wiring, the
`DT_SET_UID`/`DT_ERROR` command set and `demotag()` method, and the tool itself)
rather than carrying dead code, vs. keeping it for historical reference. Decide
before the next housekeeping pass; if removing, it is a clean self-contained delete.

## 9. Consider an Android emulator back-end for pn532emulate / pn532mitm
Today the EMULATOR (target) role in `pn532emulate.py` and `pn532mitm.py` is a PN532
driven via `TgInitAsTarget`. Investigate using an Android phone (Host Card Emulation)
as the emulator instead - there is already precedent for Android integration
(`READER_ANDROID` / `rfidiot/pyandroid.py`, an Android NFC device over a socket), so
the socket-relay form of `pn532mitm` could terminate at an HCE app on the phone.

Why it's worth it: cheap, ubiquitous hardware (no PN532/ACR122 needed for the target
side); and it may sidestep the PN532's forced `08` UID first byte (the chip only
takes a 3-byte NFCID1t and hard-wires byte 0 to `08` - see the note in
`pn532emulate.py`/`pn532mitm.py`). Exact for ePassports, but a hard limit otherwise.
(Update: at the UID layer this is now beaten on libnfc PN53x by `emulateuid.py` - see section 14.)

Caveats to check first: Android HCE emulates an ISO/IEC 14443-4 Type A PICC at the
**APDU** level only (SELECT-AID routed to a service) - the app does not drive
low-level anticollision, and the UID is still OS-controlled (typically a random UID
that also begins with `08`), so HCE may not actually buy arbitrary-UID emulation
either. It also cannot emulate raw MIFARE Classic. So the realistic win is a
convenient APDU-level target for the eMRTD/EMV MITM path, not full low-level control;
confirm what a current Android release exposes before committing. Minimum viable: an
HCE app speaking the existing `pn532mitm` socket protocol as the EMULATOR end.

## 10. Chameleon Ultra helper app (reader + emulator back-end over serial)
**[DONE] Reader back-end** (`READER_CHAMELEON`, commit adds `rfidiot/pychameleon.py`):
the Chameleon Ultra works as an ISO 14443-A reader over USB CDC serial - frame codec,
USB auto-detect, firmware-version gate, `HF14A_SCAN_KEEP` select, and a T=CL APDU
engine (I-block toggling, S(WTX), receive chaining) over `HF14A_RAW`. Hardware-verified
on hw_v1 / fw v2.2.0: a full `mrpkey.py -R READER_CHAMELEON` ePassport read (BAC +
secure messaging + EF.COM/SOD/DG1/DG2/DG14, incl. the 18 KB DG2 JPEG via chaining;
Passive Auth confirms the DG hashes).

**[DONE] MIFARE Classic reader ops** (`MF1_AUTH/READ/WRITE` 2007/2008/2009 in
`pychameleon.py`; `READER_CHAMELEON` branches in `login`/`readblock`/`writeblock`,
library `VERSION` 3.1c). The firmware auths on every MF1 command, so `login()` runs
`MF1_AUTH` to verify + stash the key and the subsequent `readMIFAREblock`/`writeblock`
re-auth with it. New `CU0x` error strings (`ChameleonErrorCodes`) + the "gemeral"->
"general" punt fix. Hardware-verified on a MIFARE Classic 1K (SAK 08, transport Key A
`FFFFFFFFFFFF`): `readmifare1k.py` (full dump + access-bit decode), `loginall.py`,
`readmifaresimple.py`, `bruteforce.py` all read; `writemifare1k.py` writes data blocks
(sector trailers correctly skipped, verified by read-back); `rfidiot-cli.py` MF
KEY/AUTH/DUMP/READ/WRITE/WIPE/CLONE all work (WIPE rewrites trailers/keys; CLONE
source->blank copy verified by read-back); wrong key / non-Classic fails cleanly
with `CU01`. (Also fixed a Py3 bug surfaced in
`rfidiot-cli.py` MF WRITE: `len(data) / 16` -> `// 16`, which made `end` a float and
broke the `{end:02X}` format.)

**[DONE] MIFARE Ultralight (Type 2) read** over the Chameleon (library `VERSION`
3.1d). `pychameleon.ul_read()` does a no-auth 14443-3 READ (`0x30`) via `HF14A_RAW`
(CRC on, no RATS) returning 16 bytes; the `READER_CHAMELEON` `readblock` branch routes
to it when no MIFARE key is stashed (Classic logs in first; UL/NTAG never does), the
analogue of `libnfc_mifare_read_block`. Also guarded `readmifareultra.py`: a header-
block read failure now exits cleanly instead of crashing on an undefined `lock0`
(`NameError`, a pre-existing bug on ANY reader when the read fails). Hardware-verified
on a MIFARE Ultralight (UID `047BFDB22D6181`): `readmifareultra.py -R READER_CHAMELEON`
reads the pages + lock/OTP decode.

**[STARTED] Emulator / slot tooling** (`chameleon.py`, library `VERSION` 3.1e).
pychameleon gained the slot/emulation commands (SET_ACTIVE_SLOT 1003, SET_SLOT_TAG_TYPE
1004, SET_SLOT_DATA_DEFAULT 1005, SET_SLOT_ENABLE 1006, SLOT_DATA_CONFIG_SAVE 1009,
GET_ACTIVE_SLOT 1018, GET_SLOT_INFO 1019, HF14A_SET_ANTI_COLL_DATA 4001,
MF1_WRITE_EMU_BLOCK_DATA 4000, EM410X_SET_EMU_ID 5000) plus the TagSpecificType /
TagSenseType constants, plus `reboot()` (ENTER_BOOTLOADER 1010 - the only reset the
firmware offers; there is no power-off command). New `chameleon.py` tool: `INFO`
(list the 8 slots + active), `SLOT <n> UID <hex> [TYPE/ATQA/SAK/ATS]` (emulate an
arbitrary 4/7/10-byte UID - the win over the PN532's forced `08`), `SLOT <n> MFLOAD
<dump>` (load a raw MIFARE dump via MF1_WRITE_EMU_BLOCK_DATA + anti-coll from block 0),
and `REBOOT`. Hardware-verified end-to-end: `SLOT 8 UID 11223344` was read back over
the air by an independent reader (ACR122U `-f ccid`): `Tag ID 11223344 ATQA 0004
SAK 08 MIFARE Classic 1K`. A full-card clone (`MFLOAD` of a 64-block dump) emulated and
read back sector-for-sector too; over-the-air read-back of the emulated tag is
coupling-sensitive (varies run to run - a stable antenna mount helps).

To enable writing/cloning cards, two general (non-Chameleon) additions landed in the
same `VERSION` 3.1e change:
- **libnfc/ACR122CCID MIFARE Classic write**: `libnfc_mifare_write_block()` +
  `writeblock()` libnfc branch (none existed before). The PN532 InDataExchange reports
  a bogus 0x02 status on a MIFARE write even when it lands, so the write verifies by
  reading the block back (re-auth with the key stashed by `libnfc_mifare_login`).
- **dump trailer-key patching**: `mifare_is_trailer()` + `mifare_patch_trailer()`
  helpers, used by `rfidiot-cli MF READ`, patch the authenticating key back into a
  dumped sector trailer (a card never returns Key A - it reads as 000000 - so an
  un-patched dump can't be cloned/written back). `rfidiot-cli CLONE` and
  `readmifaresimple COPY` already reconstruct trailers on write.

**Remaining:**
- `chameleon.py`: `SLOT <n> EM410X <id>` (LF slot + EM410X_SET_EMU_ID; the pychameleon
  method exists, just the tool sub-command).
- LF EM410x reader (`EM410X_SCAN` 3000) if wanted.
- **MIFARE Ultralight / Type 2 WRITE, across the board.** Read is done (above) but
  there is no UL *write* on any back-end: `writeblock()` on PCSC/ACS/libnfc/Chameleon
  all target MIFARE Classic (16-byte block, and on the Chameleon an `MF1_WRITE` that
  needs a stashed key -> `CU04` for a keyless UL). Add a no-auth 14443-3 WRITE
  (`0xA2`, **4 bytes to one page**) path and route `writeblock()` to it for Type 2 the
  same way reads now route (no stashed key / SAK `00`):
  - `pychameleon.ul_write(page, data4)` via `HF14A_RAW` - note UL WRITE answers a 4-bit
    **ACK** (`0x0A`), not a CRC'd frame, so the response framing differs from `ul_read`
    (no `CHECK_CRC` on the reply) - verify on hardware.
  - libnfc has `MC_WRITE` (`0xA0`, 16-byte compatibility write) already; add the UL
    `0xA2` 4-byte write too for NTAG/UL that reject `0xA0`.
  - a client tool (`writemifareultra.py`, mirroring `readmifareultra.py`) and make
    `rfidiot-cli.py WRITEHEX` accept a 4-byte UL page.
  - DESTRUCTIVE + page 3 is one-way OTP and pages 0-2 are UID/lock: tools must refuse
    or loudly warn on pages <= 3; test only on a user data page with read-back/restore.

Add support for the Proxgrind/RRG **Chameleon Ultra** (and Lite) as both a reader
and an emulator. Unlike the PN532 it drives its own anti-collision, so it can emulate
an **arbitrary 4- or 7-byte UID** (no forced `08` first byte - see the note in
`pn532emulate.py`/`pn532mitm.py`), which also makes it a strong emulator candidate for
the MITM/clone use in sections 8-9.

**Prerequisite: current firmware (>= v2.2.0, the modern command set).** The reader
path depends on `HF14A_RAW` (2010); it and other modern commands (`HF14A_SCAN_KEEP`
2016, `GET_GIT_VERSION`, `GET_SLOT_INFO`, `GET_DEVICE_MODEL`) are absent on old
firmware and return status `0x67 INVALID_CMD` (verified against a unit on an ancient
build: `GET_APP_VERSION` reported `00 01`, `HF14A_SCAN` worked but had no ATS field,
and `HF14A_RAW` was unimplemented). So the back-end must, on open, read
`GET_APP_VERSION`/probe `HF14A_RAW` and refuse with a clear "update the Chameleon
firmware (RfidResearchGroup/ChameleonUltra latest release, ultra-dfu-app.zip)" message
rather than failing obscurely. Document the firmware floor in README/CLAUDE.md too.

Protocol (from RfidResearchGroup/ChameleonUltra `software/script/chameleon_com.py` +
`firmware/application/src/data_cmd.h`): USB CDC-ACM serial at 115200. Binary frame,
all multi-byte fields big-endian:

    SOF(1)=0x11 | LRC1(1) of SOF (always 0xEF) | CMD(2) | STATUS(2) | LEN(2) |
    LRC2(1) over SOF..LEN | DATA(LEN) | LRC3(1) over SOF..DATA

where each LRC = `(0x100 - (sum(preceding bytes) & 0xFF)) & 0xFF`. A response reuses
the same frame (CMD echoed, STATUS = result code, DATA = payload). Auto-detect the
port by the device's USB VID/PID, as the official client does.

Key command IDs (decimal):
- device/mode: GET_APP_VERSION 1000, GET_DEVICE_CHIP_ID 1011, GET_DEVICE_MODE 1002,
  CHANGE_DEVICE_MODE 1001 (reader vs. tag/emulator).
- reader HF: HF14A_SCAN 2000 (UID/ATQA/SAK), HF14A_RAW 2010 (arbitrary APDU
  transceive - the ISO-7816 path ChAP/mrpkey/rfidiot-cli need), MF1_AUTH 2007 /
  MF1_READ 2008 / MF1_WRITE 2009. reader LF: EM410X_SCAN 3000.
- emulation/slots: SET_ACTIVE_SLOT 1003, SET_SLOT_TAG_TYPE 1004, SET_SLOT_ENABLE 1006,
  SLOT_DATA_CONFIG_SAVE 1009; HF14A_SET_ANTI_COLL_DATA 4001 (set emulated UID/ATQA/SAK
  - the arbitrary-UID win), MF1_WRITE_EMU_BLOCK_DATA 4000 (load a MIFARE dump block by
  block), EM410X_SET_EMU_ID 5000.

Integration surface (mirrors the libnfc / planned pm3 branches in section 6):
- `rfidiot/pychameleon.py` support module (analog of `pynfc.py`): pyserial open/close
  + port auto-detect, the frame codec above, `send(cmd, data) -> (status, resp)`, and
  typed helpers for the commands listed. Defensive parsing (validate each LRC) and a
  firmware-version pin, since command IDs can shift across releases.
- new `READER_CHAMELEON` constant in `RFIDIOt.py`; a branch in the ~10 reader methods
  (`__init__`, `info`, `reset`, `select`, `hsselect`, `send_apdu`, `login`,
  `readblock`, `readMIFAREblock`, `shutdown`), using CHANGE_DEVICE_MODE->reader +
  HF14A_SCAN for select and HF14A_RAW for APDU transceive.
- option wiring in `rfidiot/__init__.py`: `-R READER_CHAMELEON` with the serial port
  via `-l` (or auto-detect), mirroring the `-f` libnfc handler.
- new root tool, e.g. `chameleon.py`, for the emulator/loader side:
  - `SLOT <n> UID <hex> [ATQA <hex> SAK <hex>]` -> active slot + 14A type +
    HF14A_SET_ANTI_COLL_DATA + save (arbitrary UID, incl. 7-byte).
  - `SLOT <n> MFLOAD <dump.bin|.mct>` -> MF1_WRITE_EMU_BLOCK_DATA per block + anti-coll
    from block 0 + save (clone a dumped MIFARE Classic 1K/4K into a slot).
  - `SLOT <n> EM410X <id>` -> EM410X_SET_EMU_ID + save.
  This also lets `rfidiot-cli.py DUMP` (read a card via the reader back-end) feed
  straight into a Chameleon slot - i.e. "clone to Chameleon".

Caveat for the MITM (section 9 context): the Chameleon's HF emulation is **slot/data
based** (it answers from stored anti-coll + MIFARE block data), not a live
ISO-14443-4 APDU relay like the PN532's `TgInitAsTarget`. So it is ideal for cloning a
dumped card or a chosen UID, but is **not** a drop-in live-relay emulator for
`pn532mitm` unless the firmware exposes an APDU-forwarding emulation mode - check
before assuming the MITM target role. Minimum viable here: the reader back-end
(HF14A_SCAN + HF14A_RAW) so ChAP/mrpkey/rfidiot-cli work over a Chameleon, plus the
`chameleon.py` UID/dump loader.

## 11. ACR122U long-response reads over libnfc - **[DONE]**
The ACR122U's PN532 reassembles ISO 14443-4 (T=CL) chained responses in a small
internal buffer and overflows on long records, aborting the transceive with
pseudo-status `63 27` ("RF Transmission Error" at the libnfc layer). Any 14443-4
response that chains was unreadable on this reader: an EMV issuer-public-key-
certificate record (248 bytes) and an ePassport DG2 (18 KB) both failed, so `ChAP.py`
offline auth (`-c`) and `mrpkey.py` DG reads broke over an ACR122U while working on a
PN53x. Records that fit one frame succeeded, which made it look intermittent.

Fix (commits `ee7eb03`/`e205f85`/`3406f17`, library `VERSION` 3.0g, `ChAP.py` Ver
3.1b): when the opened libnfc device is an ACR122U (detected by its `acr122`
connstring prefix - the reader name is a generic "CCID USB Reader") and a 14443-4
card is selected (SAK bit `0x20`), turn libnfc "easy framing" **off** right after
RATS and drive T=CL in software in `pynfc` - I-block number toggling, R(ACK) for
receive-side chaining, S(WTX) echoes - the same engine as the Chameleon back-end
(section 10). Two parts were needed:
- `enable_software_tcl()` (in `select()`, which `hsselect()` delegates to): each raw
  I-block now stays within one frame, so the PN532 never overflows.
- raise `NP_TIMEOUT_COM` to 3000 ms while software T=CL is active. libnfc's default
  raw-transceive (InCommunicateThru) timeout is ~52 ms; with easy framing on libnfc
  extends it itself for ISO 14443-4, but with it off we own T=CL, so a card's S(WTX)
  waiting-time-extension request (e.g. ePassport BAC's `EXTERNAL AUTHENTICATE`, which
  runs 3DES on-chip) would otherwise RF-error at ~52 ms. EMV didn't surface this (its
  reads return quickly); mrpkey's BAC did.

Scoped to the ACR122U only - other libnfc readers (the SCL3711/PN53x, which chain in
firmware) are byte-for-byte unchanged; `sendAPDU`'s raw transceive was factored into
`_raw_frame()` and shared by both paths.

Hardware-verified on an ACR122U/Touchatag (libnfc `acr122_usb`):
- `ChAP.py -f 0 -c`: full contactless EMV read, 0 driver/read errors, SDA/DDA cert
  chain recovered and verified (CA 1984-bit -> Issuer 1408-bit -> ICC 1024-bit,
  including the 248-byte chained issuer cert).
- `mrpkey.py -f 0 <MRZ>`: full ePassport BAC + secure messaging, EF.COM/SOD/DG1/DG2/
  DG14, the 18,417-byte EF.DG2 JPEG read in full via T=CL chaining.

Second unit tested (ACR122U-WB-R) - the libnfc path can't even open it, so a new
direct-CCID back-end was added. Only the Touchatag/tikitag ACR122 (PID `072f:90cc`
with older firmware) was on hand for the original fix; a retail **ACR122U-WB-R** was
tried next and exposed a deeper, unrelated problem: this unit enumerates with the
**ACR38 PID `072f:90cc`** (iProduct "CCID USB Reader", firmware string "ACR122U..."),
and *every* off-the-shelf driver misidentifies it:
- **libnfc 1.8.0 `acr122_usb`** fails its PN532 power-on init ("Unable to open NFC
  device") - libnfc 1.8.0 (2018) predates this firmware. Ruled out, each by test:
  pcscd contention, USB permissions (node is `rw` via ACL+plugdev), dead hardware
  (the PN532 answers raw CCID instantly and returns its "ACR122U" firmware string),
  an init timeout (0 ms response), and a stale bulk-IN frame (drained clean).
- **libccid/PC-SC** loads its **ACR38 contact driver** (`ACS ACR 38U-CCID`) and
  negotiates the contactless card as **T=0**. A single simple SELECT (`IDENTIFY`)
  works, but a real T=CL EMV APDU sequence fails (`Failed to transmit with protocol
  T0`, `0x80100016`) and wedges the reader off the USB bus (needs a replug).

The PN532 behind it is fine - it answers raw CCID pseudo-APDUs perfectly. So the fix
was a new **direct-CCID ACR122U back-end** in `rfidiot/pynfc.py` (`ACR122CCID`): it
talks straight to the reader's CCID bulk endpoints over `usbdevfs` (no libnfc, no
pcscd), wraps PN532 commands in ACR122U direct-transmit pseudo-APDUs (`FF 00 00 00 Lc
..`, following T=0 `61xx` GET RESPONSE), selects via `InListPassiveTarget`, and drives
each ISO 14443-4 I-block via `InCommunicateThru` through the **same** software T=CL
engine as the libnfc path (the T=CL loop was factored into `_tcl_exchange()` and a
`_ISODEP` mixin, shared by both `NFC` and `ACR122CCID`). CRC is left to the PN532
(CIU TxCRCEn/RxCRCEn, matching libnfc's HANDLE_CRC). Select it with `-f ccid` (first
ACS reader) or `-f ccid:<bus>:<dev>`; `RFIDIOt.select()` auto-enables software T=CL
for 14443-4 just as on the libnfc path (`is_acr122` is set).

Hardware-verified on the ACR122U-WB-R (`-f ccid`):
- `ChAP.py -f ccid -c`: full contactless EMV read - both AIDs (Debit Mastercard +
  companion A000000029), the whole transaction log, and the chained **248-byte Issuer
  Public Key Certificate** - offline cert chain verified end to end (CA 1984-bit ->
  Issuer 1408-bit -> ICC 1024-bit, PAN match), zero read/driver errors, no `63 27`.
- `mrpkey.py -f ccid <MRZ>`: full ePassport BAC + secure messaging, EF.COM/SOD/DG1/
  DG2/DG14, the 18,417-byte EF.DG2 JPEG read via T=CL chaining, Passive Authentication
  DG1/DG2/DG14 hashes OK.

Two bugs found and fixed during bring-up:
- the T=0 `61xx` GET RESPONSE must use the ACR122U pseudo-APDU class **`FF C0`**, not
  T=0's `00 C0` (the latter returns CCID `bStatus` "command failed", so every PN532
  reply came back empty - nothing selected);
- the PN532 InCommunicateThru RF timeout defaults to ~52 ms, so a card's **S(WTX)**
  (ePassport BAC EXTERNAL AUTHENTICATE runs 3DES on-chip) RF-errored after we echoed
  the WTX. Fixed by raising RFConfiguration item 0x02 fRetryTimeout to 0x10 (~3.3 s)
  in `enable_software_tcl()` - the direct-CCID analogue of the libnfc NP_TIMEOUT_COM
  bump (section 11, WTX). EMV didn't surface it (its reads return fast); BAC did,
  exactly as on the libnfc path.

**[DONE] ISO 14443-B on the direct-CCID back-end** (library `VERSION` 3.1f).
`ACR122CCID.selectISO14443B()` polls with InListPassiveTarget 106B (the PN532 sends
REQB + ATTRIB itself) and `RFIDIOt.select()` takes over T=CL in software for
14443-4 Type B cards, as for Type A. Two things were needed:
- **CID-aware T=CL.** The PN532's ATTRIB assigns CID 1 (= Tg), and a card given a
  non-zero CID ignores blocks without it (verified: SELECT without CID = no answer,
  with CID = `9000`). `_tcl_exchange()` now takes an optional `cid`: every I/R/S block
  carries PCB bit `0x08` + the CID byte, and the card's echoed CID is stripped. With
  no CID the frames are byte-for-byte unchanged. The CID is only used when the ATQB
  says the card supports it (FO bit 0).
- **Stale-reply fix in the CCID transport.** `_xfrblock()` accepted any bulk-IN
  message, so one late reply (e.g. a poll the reader gave up on with `63 0x`, or one
  left from a previous process) shifted every later exchange by one, and the
  `61xx` GET RESPONSE length was then applied to the wrong command (truncated
  replies). It now drops messages whose type/`bSeq` don't match the command sent.
  Affects Type A on this back-end too (strictly a fix).
Hardware-verified on an ACR122U-WB-R (`-f ccid`) with a Type B (random-PUPI) GBR
ePassport: `mrpkey.py -f ccid <MRZ>` full BAC + SM read, EF.COM/SOD/DG1/DG2/DG14,
18 KB DG2 via chaining, PA hashes DG1/DG2/DG14 OK. Not done on the libnfc path
(libnfc doesn't expose the ATTRIB-assigned CID; untested there).

Remaining on the direct-CCID back-end:
- Jewel and iClass `select*` return None.
- **[DONE] MIFARE Classic on the direct-CCID back-end** (library `VERSION` 3.1h),
  hardware-verified on a MIFARE Classic 1K: `readmifare1k.py` (full card),
  `loginall.py`, `rfidiot-cli` MF KEY/AUTH/DUMP/READ (1 KB dump, trailer key patched)
  and single-block writes via WRITEHEX and MF WRITE (block 05 written, read back,
  restored; a wrong-key write fails cleanly in 0.6 s). Fixed on the way: a wrong-key
  auth crashed the tools with a USB `TimeoutError`. The PN532 keeps RF settings
  across processes, and `enable_software_tcl()` raises fRetryTimeout to ~3.3 s, so a
  later MIFARE auth with a wrong key (the card just stays silent) waited longer than
  the 3 s USB read. Now `_pn532_init()` and `configMifare()` restore the PN532
  default RF timeouts, and `_xfrblock()` reports a USB timeout as a failed exchange
  (the late reply is dropped by the bSeq check).
- **[DONE]** (library `VERSION` 3.1h) **Sector trailers in dumps and trailer
  writes.** `login()` records the key type + key that actually authenticated (cleared
  on failure; reader branches moved unchanged into `_login()`), and
  `readMIFAREblock()` patches every sector trailer it reads with that key, so every
  dump on every back-end is clonable (`rfidiot-cli` MF DUMP/READ, `readmifare1k`,
  `readmifaresimple`, ...). And `libnfc_mifare_write_block()`'s read-back check no
  longer fails every trailer write (Key A always reads back as zeros, so CLONE/WIPE/
  MF WRITE of a full dump stopped at the first trailer): for a trailer it patches in
  the auth key, accepts an all-zero (hidden) key field, and so verifies the access
  bits + user byte and any key the card shows. Hardware-verified on `-f ccid`:
  trailers show the real Key A; block 07 rewritten with its own bytes reports OK
  (was "Failed"), sector intact. The mismatch cases (access bits / visible Key B /
  data block) are unit-tested offline, not on hardware.
- **[DONE]** `writemifare1k.py` (v3.0c) called `card.login(sector, ...)` with the
  **sector** number, but `login()` takes a **block** number on PC/SC/ACS/libnfc/CCID/
  Chameleon (only the ACG serial branch sends it as a sector; `readmifare1k` already
  passes `sector * 4`). So for sector N it authenticated block N (another sector) and
  the write to block 4N was refused; 4N+1/4N+2 then landed only because the libnfc
  write's read-back re-authenticates the right sector. Hardware-confirmed on `-f ccid`
  (45 of 135 writes failed - exactly blocks 4N), fixed to `sector * 4`: all 135 writes
  OK, card contents match, trailers untouched; card restored from a backup dump
  afterwards. (The tool still writes each sector once per key type A/B/FF - harmless.)
- **[DONE]** (library `VERSION` 3.1g) Type B fallback in the tools: `rfidiot-cli.py`
  IDENTIFY/SELECT/HSS (v3.1d), `cardselect.py` (v3.1c) and `ChAP.py` (3.1c) now try
  `select("B")` when no Type A card answers (only libnfc/CCID distinguish A from B;
  other readers ignore `cardtype`, the Chameleon refuses B at once). IDENTIFY and
  cardselect print PUPI / Application Data / Protocol Info for a Type B card. A Type B
  select now clears the stale Type A ATQA/SAK. Also fixed on this back-end: a second
  select in a row failed (A or B) because the card was still activated and ignored
  REQA/REQB - `selectISO14443A/B()` now cycle the RF field first, as the libnfc path
  does. Hardware-verified on `-f ccid`: `IDENTIFY SELECT HSS 4 IDENTIFY` all succeed on
  both a Type B ePassport and a Type A Debit Mastercard; `ChAP.py -c` and the full
  `mrpkey.py` read unchanged. Not changed (no Type B use): the MIFARE/LF/Hitag tools,
  `readtag.py` (block reads), `send_apdu.py` (PC/SC only), `nfcid.py` (Android), the
  JCOP tools (Type A cards); `isotype.py`/`multiselect.py` already tried B.
- Consider auto-falling back to the direct-CCID back-end when libnfc fails to open an
  `acr122` device, instead of requiring the explicit `-f ccid`.
- A lighter alternative worth noting: an `/etc/libccid_Info.plist` override mapping
  `072f:90cc` to the ACR122U PICC behaviour might fix the PC/SC path too (untried).

- **Bare libnfc connstring (`-f pn53x_usb`) opens the wrong device.** Passed as-is
  to `nfc_open()`, libnfc 1.8's `pn53x_usb` driver (from memory of its source, not
  checked here) doesn't filter by VID/PID when no bus:dev is given: it opens the first
  USB device it can, resets it, tries to set its configuration and gives up on
  failure. Seen 2026-10-12: `-f pn53x_usb` failed with "Unable to set USB
  configuration (EPERM) ... device 1d6b:0003" (the root hub) while
  `-f pn53x_usb:003:009` opened the SCL3711. Risk: on a host where the first
  openable device is writable, the bare form would reset an unrelated device. Fix
  (not done): in `pynfc.NFC.configure()`, resolve a bare driver name via sysfs to the
  first matching VID:PID and rewrite it to `<driver>:BBB:DDD` (like
  `ACR122CCID._find()`); raise a clear error if none. Tables: `pn53x_usb` 04cc:0531,
  054c:0193, 04cc:2533, 04e6:5591 (SCL3711), 04e6:5594, 054c:02e1, 1fd3:0608;
  `acr122_usb` 072f:2200, 072f:90cc, 072f:2214. Then fix `docs/readers.md`, which says
  the bare form opens the first match.

Other ACR122-family variants (ACR122T, ACR1222L, clones/relabels) may differ again;
the software-T=CL fix should still apply on any that libnfc *can* open (it detects by
the `acr122` connstring prefix), and the direct-CCID back-end covers ACS units that
libnfc/pcscd cannot. May relate to the open "ACR122 reader support" issue #30.

Affected tools (the 14443-4 APDU path over an ACR122U via libnfc): `ChAP.py` and
`mrpkey.py` (both verified above); `rfidiot-cli.py` APDU/SELECT/IDENTIFY;
`jcopsetatrhist.py`/`jcopmifare.py` contactless JCOP; `nfcid.py` (enables the mode but
only reads the UID). NOT affected: any non-ACR122U libnfc reader; PC/SC-only tools
(`send_apdu.py` uses `pcsc_send_apdu` directly; `pn532mitm.py`/`pn532emulate.py` use
the ACS path); serial readers; all MIFARE Classic/Ultralight tools (SAK lacks `0x20`
and/or go via `configMifare`, which forces software T=CL off); LF tools.

Known limitation: software T=CL sends each command as a single I-block (no SEND-side
chaining), matching the Chameleon back-end. A command APDU whose data field exceeds
one frame (extended-length / >~255-byte command) over an ACR122U+14443-4 wouldn't be
chained. The read flows (passport, EMV, IDENTIFY, JCOP select/auth) never do this; the
only realistic trigger is loading a large data/applet block to a JavaCard via
`jcopmifare`/`jcoptool` - and GP load blocks are <=255 bytes and normally done over
contact PC/SC. If ever needed, send-side chaining is a small addition. May relate to
the open "ACR122 reader support" issue #30 (section 7) - check it against this.

Existing tools the reader back-end would unlock (exposes 14443-A select + ISO-7816
APDU transceive + MIFARE Classic auth/read/write, and LF EM410x read; NO 14443-B,
15693 or Hitag):
- Works well: `rfidiot-cli.py` (best fit - IDENTIFY/APDU/DUMP/SELECT/MF *), `mrpkey.py`
  (ePassport APDU), `ChAP.py` (contactless EMV APDU), `send_apdu.py`, `nfcid.py`; the
  MIFARE Classic tools `readmifare1k.py`/`writemifare1k.py`/`readmifaresimple.py`/
  `formatmifare1kvalue.py`/`loginall.py`/`bruteforce.py`/`copytag.py`/`unique.py`;
  `readmifareultra.py` (Ultralight via raw 14A); and the select/identify tools
  `cardselect.py`/`multiselect.py`/`isotype.py`/`readtag.py`.
- Works but caveated: `ChAP.py`/`mrpkey.py`/`isotype.py` only for **Type A** cards
  (EMV and ICAO also allow Type B, which the Chameleon can't read - keep PC/SC or
  libnfc for those); `jcoptool.py`/`jcopmifare.py`/`jcopsetatrhist.py` only for
  **contactless** JCOP (their usual contact T=0 path is out).
- Out of scope: the 125 kHz / Hitag tools `hitag2brute.py`/`hitag2reset.py`/
  `hidprox.py`/`fdxbnum.py`/`q5reset.py`/`lfxtype.py`/`readlfx.py`/`writelfx.py`
  (Chameleon LF *reader* only does EM410x scan + T55xx write, not HID/Hitag/FDX-B/EM4x
  reads); and `froschtest.py`/`demotag.py` (those are specific serial readers).

## 12. libnfc card-emulation (EMULATOR role) for pn532emulate / pn532mitm - **[DONE]**
The EMULATOR (target) role in `pn532emulate.py` and `pn532mitm.py` used to require an
ACS PN532 (the `TgInitAsTarget` ACS pseudo-APDU path). A libnfc ACR122U/tikitag (`-f`)
can now take that role too, **as well as** the ACS path - not instead of it. Section 9
(Android HCE) remains a future third back-end for the same role.

Fix (commits `7e0f769` pn532emulate, `e771bcf` pn532mitm; library `VERSION` 3.1b).
New pynfc target-mode helpers on the `NFC` class: `make_iso14443a_target()` builds an
ISO 14443-A `NFC_TARGET` (ATQA/UID/SAK/ATS), `initAsTarget()` enters target mode and
blocks for activation, `targetReceive()`/`targetSend()` exchange frames. Critical
ordering: libnfc "easy framing" must be set **after** `nfc_target_init` (it resets the
device properties), else target send/receive returns `NFC_ENOTIMPL` (libnfc only
implements the easy-framing receive path for DEP). Also fixed `nfc_perror`'s argtype
(`c_char_p`, was `c_wchar_p`) so it prints the whole label.

`pn532emulate.py` dispatches by the SAK bit `0x20` of the requested card:
- **Type 4** (ISO 14443-4 / T=CL / APDU): easy framing **on**, the chip drives T=CL and
  we answer bare APDUs - the `nfc-emulate-forum-tag4` approach. Needs a PN532
  (ACR122U/tikitag) that answers RATS in hardware.
- **Type 2** (ISO 14443-3 / Mifare UL memory): raw framing, a 16-page image (page 0 =
  UID, page 3 = CC `E1100600`, page 4 = `0300FE00`), serving `READ`(0x30) and `HALT`.

`pn532mitm.py` adds a libnfc EMULATOR side over the socket relay (`-f <n>
reader:HOST:PORT`): it presents an ISO 14443-4 target and synthesises the **same ACS
wire framing** the ACS emulator would (`D503..` firmware, `D58D..` activation,
`D587..` TgGetData, `targetSend(data+errorcode)` for TgSetData), so the READER side
stays the unchanged PC/SC code - on the same host (two shells) or another machine.

Proven matrix (hardware-verified):
- Type 2 emulation works on **both** the SCL3711 (PN533) and the tikitag (read back as
  a MIFARE Ultralight).
- Type 4 emulation works on the **tikitag/ACR122U** (`<< 00A4000C023F0000  >> 9000`).
- Type 4 does **not** work on the SCL3711 *via pn532emulate/pn532mitm*: in libnfc
  easy-framing target mode the chip is expected to run T=CL itself, and the PN533 can't,
  so it hands the RATS up (NFC_ENOTIMPL) and a Type 4 target is refused with a clear
  message. (The ACR122U/PN532 runs T=CL in hardware.) This is NOT a chip limit on Type 4
  emulation as such: `relayuid.py` (section 17a) runs T=CL on the host in *raw* target
  mode and does full ISO 14443-4 emulation on the SCL3711/PN533 - the earlier "can't
  meet RATS timing" wording was wrong; it's only the chip-does-T=CL path that fails.
- `pn532mitm` relay end-to-end: tikitag as the libnfc EMULATOR + the existing PC/SC
  reader side, a full ePassport read (`mrpkey.py`) relayed cleanly.

Remaining / limits:
- The `pn532mitm` libnfc emulator is **Type 4 only** (the Type 2 memory path lives in
  `pn532emulate`, not the relay); and it uses a default/passed ATS - the real card's
  ATS is not yet relayed over the socket (fine for most readers, may matter for picky
  ones).
- libnfc can't drive a reader **and** an emulator on the same host (device contention),
  so the libnfc emulator is socket-only: two shells on one host (reader on PC/SC,
  emulator on libnfc) or split across two machines. The PN532's hard-wired `08` UID
  first byte (section 9) still applies.

## 13. ELATEC TWN4 reader back-end (`READER_TWN4`)
**[DONE] HF core** (library `VERSION` 3.1i, `rfidiot/pytwn4.py`). Drives a TWN4 running
ELATEC's Simple Protocol app (ASCII mode, CRC off) over USB CDC (auto-detected,
`09d8:0420`) or `-l` for a true-serial unit. Function numbers from ELATEC's
`twn4.sys.h`, frame formats from the Simple Protocol doc (DocRev25) and confirmed on
the hardware (TWN4 MultiTech 2, `TWN4/B1.50/NCF5.25/PRS1.04/AV`). Checked against API
Reference DocRev31: all functions used match. DocRev31 also lists the system parameter
`ISO14443_3_TDX_CRCCONTROL` (34), which makes the firmware add/strip the CRC on raw
frames (verified on the reader); the driver forces it to 0 with `SetParameters` on
open, so a reader left with it set still works. (Not checked: Simple Protocol DocRev26+.)
- select: `SearchTag` narrowed to the requested type with `SetTagTypes`, then the
  reader's tag types are restored at once (the TWN4 keeps them until reset, and tools
  often exit without `shutdown()`); ATQA (LSB first from the reader, reversed), SAK,
  ATQB / answer to ATTRIB (CID).
- APDUs: `ISO14443_4_TDX` returns at most 255 bytes and the TWN4's own RATS (sent only
  when asked for the ATS) announces FSD 256, so EMV certificate records failed. Now:
  RATS sent by RFIDIOt with FSDI 7 (FSD 128) for SAK-bit-0x20 Type A cards, and T=CL in
  software (`pynfc._tcl_exchange`) over raw `ISO14443_3_TDX` frames with host-side
  CRC_A/CRC_B (checked against ISO 14443-3 Annex B and the ELATEC doc's example).
- Tools: `ChAP.py` (3.1d), `rfidiot-cli.py` IDENTIFY (v3.1f), `cardselect.py` (v3.1d),
  `isotype.py` (v3.1c) treat `READER_TWN4` like libnfc.
- Hardware-verified: `ChAP.py -c` on a Debit Mastercard (all records incl. a 256-byte
  issuer-cert record, chain verified); `mrpkey.py` on a Type B ePassport with BAC and
  PACE-AES (full read, PA hashes OK, ~8 s); IDENTIFY/SELECT/HSS (repeated), APDU,
  `cardselect`, `isotype` on Type A and B.

Remaining:
- MIFARE Classic / Ultralight (`API_MIFARECLASSIC` 11, `API_MIFAREULTRALIGHT` 12) for
  the MIFARE tools; NTAG (32), DESFire (15).
- LF tags via `SearchTag` (EM4102, HID Prox, FDX-B, Indala, AWID, ...) for the LF
  tools; also ISO 15693 (13), iCLASS (17), LEGIC, FeliCa.
- Type B frame size: the TWN4 sends ATTRIB itself, with its own max frame size; an
  ePassport with 118-byte reads works, but a Type B card chaining frames > 255 bytes
  would fail (no way found to re-ATTRIB).
- True serial (UART) TWN4 untested (only USB CDC).
- `chameleon`-style `twn4.py` tool for reader config (beep/LEDs, tag types)? Optional.

## 14. Card emulation on the ACR122U over direct CCID (`-f ccid`) - **[DONE]**
The direct-CCID back-end now has target (card-emulation) mode: TgInitAsTarget,
TgGetData/TgSetData (the PN532 runs ISO 14443-4 itself) and TgGetInitiatorCommand/
TgResponseToInitiator (raw frames) - the same calls as the libnfc back-end, so
`pn532emulate` and `pn532mitm` run over `-f ccid`, the only route that works on the
ACR122U-WB-R. Verified with the WB-R emulating and the SCL3711 reading: a plain target
(`08AABBCC`, ATQA byte order as libnfc sends it), and `pn532emulate` Type 4 (the PN532
answers the RATS; the APDU arrives and gets 9000). A host answering ISO 14443-3
anticollision itself (to beat the hard-wired `08` first UID byte) gets REQA -> ATQA and
ANTICOL -> UID+BCC answered, but the PN533 reader's SELECT arrives as a bare `93` (no
CIU error flags) and no select completes - unknown whether that is the PN533 reader or
the PN532 emulator; needs another real reader (a PN532 one, or a phone).
**The WB-R can't be interrupted in target mode**: sending anything while a target
command is pending wedges it until replugged - libnfc's PN532 ACK-frame abort, the
CCID ABORT request, a USB reset, or simply the next process opening it (all
hardware-tested), and its Set Timeout (FF 00 41) is refused with 63 00. So the back-end
never sends while one is pending, and on close waits for any reader to be presented
(Ctrl-C again gives up; a hard kill can't be handled - replug). Note also that a raw
7-bit REQA sent through that path as an initiator wedges it.
- `pn532mitm` with a non-ACS READER side: when the EMULATOR is remote the READER only
  selects the real card and relays APDUs, so it now runs on any APDU reader (synthetic
  PN532 firmware/status replies; Type B sources presented as Type A, ATQA 0004 SAK 20).
  Verified on one host over loopback: TWN4 reading a Type B ePassport, ACR122U-WB-R
  `-f ccid` emulating, SCL3711 as the victim (SELECT AID + GET CHALLENGE relayed).
  Full `mrpkey` read through it (BAC, EF.COM/SOD/DG1/18 KB DG2/DG14, PA hashes OK).
  Relay timing: the victim's frame waiting time is set by the PN532's own ATS
  (`05 75 33 92 03`: FWI 9, ~155 ms - TgInitAsTarget only takes the historical bytes;
  no other way to raise FWI found yet).
  Two early runs stalled at a file's first 118-byte read: those replies took ~124 ms
  because send_data()'s three small writes hit Nagle + delayed ACK, 41 ms each way on
  loopback. With TCP_NODELAY and one write per message the worst relay is 55 ms
  (TWN4 + passport ~43 ms), 5/5 full reads. Across two hosts the network round trip
  comes out of the remaining ~100 ms. Once, the session didn't end when the victim
  left (no field drop seen, probably the TWN4's field reaching the emulator) - Ctrl-C.

## 15. Replacement Android target + "rfidiot" Android app
The current `READER_ANDROID` back-end (`rfidiot/pyandroid.py`, 2011, Lateral Security)
is dormant and broken under Python 3: it is a plain-text TCP server on port 4444 that a
companion Android app connects to, but `self.c.send("getUID\n")` sends a `str` where
Py3 sockets need `bytes` (TypeError on the first call), `select()` returns raw `recv`
bytes that are later string-concatenated, framing is newline-split with a fixed 1024-byte
`recv` (breaks on larger or newline-bearing responses), and `sendResults()` has a
`results`/`result` name bug. There is no matching open app in the repo.
Plan - rebuild it as two pieces:
- **Back-end (`READER_ANDROID`):** a clean Py3 transport. Binary-safe, length-framed
  messages (not newline-split); encode/decode at the socket edge; handle responses of
  any size; proper connect/teardown and timeouts. Keep the existing API surface
  (`select()` -> UID + ideally tag type / `sens_res` / `sel_res`, `sendAPDU()` /
  `send_apdu()`), so `ChAP`, `mrpkey`, `send_apdu`, `nfcid` work over it unchanged.
  Decide transport: TCP over Wi-Fi, or USB via `adb forward` (more reliable, no LAN).
- **"rfidiot" Android app:** the companion on the phone, speaking that protocol.
  - **Reader (PCD) role:** use Android's NFC `IsoDep`/`NfcA`/`NfcB` to read a card held
    to the phone and relay APDUs - the phone becomes the reader.
  - **Card-emulation (HCE) role:** Android Host Card Emulation can present a Type 4
    (ISO 14443-4) target with arbitrary AIDs and answer APDUs from the host - something
    neither the PN532 nor the PN533 UID limit allows cleanly. This would give a real
    EMULATOR and MITM back-end on commodity hardware (cf. sections 12/14), and HCE is
    not bound to the `08` first-UID-byte limit the PN53x target mode has (section 9).
    Caveat: stock Android HCE does not let an app set the UID (the NFC controller sends
    a random one), so a chosen UID still needs a rooted device or a patched controller.
  - Nice to have: show tag info / dumps on the phone, drive LF where the phone can't
    (it can't - HF only), act as the victim-side logger for MITM runs.

## 16. PC/SC MIFARE Classic via General Authenticate (FF 86) - **[DONE, partial hw]**
The generic PC/SC MIFARE path used the deprecated FF 88 authenticate and SCM-style key
slots (0x60), which modern CCID readers reject; fixed to load the key to volatile slot 0
(FF 82 00 00) and use PC/SC v2.01 General Authenticate (FF 86), with a full 16-byte block
read (FF B0 .. 10) instead of the SCM Le=01 size-probe. Unknown readers now default to
generic PC/SC, not OMNIKEY. ACS keeps acs_mifare_login; OMNIKEY/SCM keep the legacy FF 88.
Verified on an Elatec TWN4 (CCID firmware, -r 0): auth + read sectors 0 and 1, trailer,
wrong-key reject; ACR122U-WB-R (-f ccid) and tikitag (libnfc) confirmed unbroken (regression).
Still to verify when the hardware is to hand:
- **OMNIKEY CardMan 5321** (legacy FF 88 path, left untouched) - not used in any recorded
  session; check MIFARE auth/read still works on it, and that it is still detected as
  READER_OMNIKEY (name starts "OMNIKEY").
- a real **ACS ACR122U PICC over PC/SC** (-r), to exercise acs_mifare_login - the WB-R and
  tikitag both go via direct-CCID / libnfc instead, so that path was not exercised here.
- an **SCM SDI010** (legacy FF 88 + 0x60 slots), if one is ever available.

## 17. True UID emulation on libnfc PN53x (`emulateuid.py`) - **[DONE]**
The PN53x answers anticollision in hardware (AutoColl) from a 25-byte buffer holding
only 3 UID bytes, so `TgInitAsTarget` always presents `08` + 3 bytes (verified by
reading the CIU Config buffer back). The way round it, as in libnfc's
`nfc-emulate-uid`: once AutoColl has activated the chip (a full select plus one more
command), it stays an activated target relaying raw frames, and the host answers
REQA/WUPA, ANTICOL and SELECT itself (CRC handling off, SAK CRC added by hand).
Without that activation, host-sent replies never go out - a plain card-mode
Receive/Transmit without AutoColl does not work, and the activation bit is read-only.
Two ways to get the priming activation:
- retry (default): prime with SAK 20, so the real reader follows its select with a
  RATS; we never answer it, the reader's activation fails, and a reader that retries
  (PN532 InListPassiveTarget does) selects again - answered by the host, so its first
  reported UID is ours.
- `-p` primer: a second reader (ACR122U `ccid`, `twn4`, or a libnfc connstring) primes
  first, so the real reader sees our UID from its first poll - but only while the
  emulator never loses RF field (see below).
**Losing the RF field releases the activation** (libnfc `-10` NFC_ETGRELEASED): after
priming on the TWN4 with its field held on, lifting the SCL3711 clear released it at
once; put back, it reports plain timeouts but relays nothing, and the next field cycle
releases it again. It needs a fresh `initAsTarget`, i.e. `08`-priming again. So `-p`
can't prime on one reader and then be carried to another; the primer's field must
overlap the real reader's. (An earlier "survives 20 s field-off" result was the
ACR122U's RFConfiguration RF-off, which evidently doesn't drop the field enough for
the PN533 to notice.)
**TWN4 as real reader: does not work.** It primes us (its RATS, or a raw `3000` after
SAK 08), but it cycles its field at every SearchTag (and on SetRFOff / SetTagTypes),
which releases the activation, so it always reads the `08` priming UID. The TWN4 has no
lower-level REQA/anticollision call that would keep the field up.
Verified (SCL3711 emulating, ACR122U-WB-R as reader): 4-byte `DEADBEEF`, 7-byte
`04A1B2C3D4E5F6` (2 cascade levels), retry mode, and `-p ccid` with the ACR122U as both
primer and reader. Host replies take ~5 ms per step over USB; the ACR122U accepts that.
Remaining:
- a primer whose field overlaps the real reader's (e.g. both readers side by side) is
  untested; so is the TWN4 as primer for a PN532 real reader.
- libnfc-connstring primer (needs a second libnfc device) untested.
- other real readers: one that cycles its field between polls can't be used (see the
  TWN4); one that doesn't retry after a failed RATS needs `-p`; one with strict ISO timing (~86 us) may not accept host-timed replies at all.
- above the UID layer: RATS/ATS + T=CL and MIFARE Classic are not emulated (Crypto1
  isn't available in PN53x target mode).
- ACR122U (PN532) as the emulator via the direct-CCID path: not tried - note a raw
  7-bit REQA sent through that path wedges the ACR122U-WB-R until replugged.

**Hardware now on hand - PN532 V3 module** (Hailege "PN532 NFC V3 Kit", Amazon B07YDG6X2V;
bare NXP **PN532**, selectable I2C / SPI / HSU-UART, no USB). A *genuine PN532*, not the
PN533/SCL3711, which unblocks several items above and elsewhere:
- the **chip-side T=CL** emulation path in `pn532emulate` / `pn532mitm` (the chip runs the
  ISO 14443-4 block protocol under easy framing, host just trades APDUs) - this needs a PN532
  and could not be tested with the PN533 SCL3711 (see section 12 and the "why separate" note
  below; `relayuid` only does Type 4 on the PN533 by running T=CL on the *host*).
- a **PN532 real reader** whose `InListPassiveTarget` retries after a failed RATS (the
  assumption behind `emulateuid` retry mode) - lets us test emulateuid/relayuid against a
  non-ACR122U reader, and PN532-vs-PN533 emulator behaviour.
- Transport: bare module, so drive it over **UART for libnfc** (`pn532_uart:` via a USB-UART
  adapter - simplest), or over I2C/SPI using the **FT232H** already slated for the PN5180
  (section 21). libnfc has `pn532_uart` / `pn532_i2c` / `pn532_spi` connstrings, so this may
  need no new RFIDIOt back-end at all - just the right wiring + connstring.
  **CONFIRMED (2026-10-23): no new back-end needed over UART.** The Hailege PN532 wired to a
  USB-UART (`/dev/ttyUSB0`) opens as `-f pn532_uart:/dev/ttyUSB0` and runs the normal
  READER_LIBNFC path - `rfidiot-cli IDENTIFY` initialised the reader and polled correctly.
  So it's usable now for reading; next, use it as the **PN532 emulator** for the chip-side
  T=CL paths in `pn532emulate`/`pn532mitm` (section 12) that the PN533 SCL3711 can't do.

### Why `emulateuid` stays separate from `pn532emulate` / `pn532mitm` (not a merge)
They are two mutually exclusive modes of the PN53x target, not a feature flag:
- `pn532emulate` / `pn532mitm`: the **chip** owns ISO 14443-3 (anticollision + CRC,
  and for Type 4 the T=CL block protocol via easy framing); the host trades APDUs.
  Consequence: the UID first byte is forced to `08`, but you get real card behaviour
  (Type 4 APDU relay, Type 2 reads).
- `emulateuid`: the **host** owns ISO 14443-3 (`targetHandleCRC(False)`, raw frames,
  host answers REQA/ANTICOL/SELECT by hand). Consequence: any UID, but nothing above
  the UID layer (RATS/APDUs are shown, not answered), and only via the AutoColl
  priming trick (retry, or a primer whose field overlaps the target reader's).
You cannot have both on one activation: either the chip answers anticollision (08 +
APDU relay) or the host does (custom UID, no higher layers). A "merge" is therefore a
second, incompatible plumbing with a different, fragile activation model - and it would
overload each tool's interface (against RFIDIOt's one-small-tool-per-task convention),
and risk the verified relay tools with experimental code. The convergence worth having
is the reverse of a merge: once host-anticollision **plus** host-side T=CL works (the
full relay below), that becomes a shared engine both a UID-aware emulator and the MITM
call - rather than cramming two paths into today's tools.

### 17a. Full relay: real UID **and** APDU relay on one chip - **[DONE]** (`relayuid.py`)
Goal: host answers anticollision with a chosen UID (`emulateuid`'s raw-frame mode) AND
then runs the ISO 14443-4 block protocol (T=CL) on the target side - answer the RATS
with an ATS, relay each I-block's APDU to a real card on another reader, wrap the reply
back - so a reader sees our UID and talks to the real card. This is the thing a naive
"merge" would imply, but it is new work, not a refactor.
- Foundation: `emulateuid` already gets REQA->ATQA, ANTICOL->UID+BCC, SELECT->SAK on a
  libnfc PN53x (SCL3711), and the RATS then arrives as a raw frame (currently "not
  handled"). So target-side software T=CL is implementable on top: answer `E0xx` (RATS)
  with an ATS, then handle I-/R-/S-blocks (PCB block numbers, chaining, WTX) - the
  mirror of the reader-side `_tcl_exchange`.
- Milestones: (1) **[DONE]** answer RATS with an ATS and confirm the victim then sends
  an I-block APDU (stub reply); (2) **[DONE]** target-side T=CL framing (I-block, block
  toggle); (3) relay the APDU to a real card (reuse `pn532mitm`'s reader side) and
  return the reply; (4) **[DONE]** end-to-end with a chosen UID; (5) **[DONE]** target-side chaining +
  a long FWT (FWI=14) for a full mrpkey/BAC read. Prototype `relayuid.py` (branch `full-relay`): verified (1)+(2) on an
  SCL3711 emulating + ACR122U-WB-R (`-f ccid`) victim - UID CAFE1234 read with our ATS
  0578808000, GET CHALLENGE relayed to the stub and the reply (08..9000) returned. Milestones
  3+4 (`-c eccid` relay to a real card) verified too: victim on the ACR122 saw UID
  CAFE1234 and, through SCL3711->Elatec, selected the real passport's eMRTD AID
  (9000) and got a real GET CHALLENGE - then a FULL mrpkey BAC read (EF.COM/SOD/DG1/18 KB DG2/DG14, PA hashes OK, 196 APDUs)
  through the relay with the victim seeing UID CAFE1234 - all 5 milestones done. The
  long FWT (ATS FWI=14 ~4.9 s) covers the slow relay round-trip; response chaining is
  implemented but rarely triggers (mrpkey reads in ~118 B chunks).
- Constraints: SCL3711 (PN533) works only in RAW target mode here (it cannot be an
  easy-framing Type 4 target); the ACR122U over `-f ccid` can't yet because its custom
  UID SELECT arrives as a bare `93` (unresolved - section 14). MIFARE Classic stays out
  of scope (Crypto1 not available in target mode).

### relayuid full relay - HW-VERIFIED 2026-10-24 (SCL3711 emulator + PN532 victim + TWN4 card reader)
- Full **EMV** relay (ChAP -c) and full **ePassport** relay (mrpkey BAC + DGs) both complete
  end-to-end through the three readers: EMV cert chain + fDDA VERIFIED, passport BAC + DG reads OK.
  Also the native-08 UID path verified via `random` (08+3 bytes) and a stub responder.
- **Fixed a real bug (relayuid v0.1c):** response fragmentation used a fixed FRAG=240 and ignored
  the victim's FSD. A libnfc PN532 victim RATSes FSDI 5 (FSD 64), so a 74 B SELECT-AID FCI (and the
  176 B cert records) sent in one I-block overflowed it and the read stalled before GPO. relayuid now
  parses the RATS FSDI and clamps response chaining to the victim's FSD (frag = FSD-3). The old
  ACR122U-WB-R victim RATSes FSD 256, which is why the earlier full relay never tripped it.
- **Rough edge (open):** the **native-08 path does not stop promptly on Ctrl-C/SIGINT** while blocked
  in `initAsTarget` (the libnfc C call swallows the signal, exactly as emulateuid's old poll loop did).
  Give the native relayuid path the same daemon-thread + `nfc_abort_command` treatment emulateuid now
  uses (or arm in short chunks). Workaround: poke the victim with one poll so `initAsTarget` returns
  and the pending SIGINT fires -> clean exit. NB SIGINT the *python* pid (not the bash wrapper); never
  SIGTERM (wedges the PN533, needs a replug/power-cycle).
- MIFARE Classic cannot be relayed (not T=CL; no Crypto1 in target mode; auth timing far exceeds a
  host relay round-trip) - confirmed, not an open item.

## 18. DESFire random-UID 0x80/0x08 quirk in emulation/relay tools
A DESFire card with random UID enabled (SetConfiguration, see section 1) returns a
changing 4-byte anticollision UID whose **first byte is `0x80`**, not the ISO/IEC
14443-3 random-ID marker `0x08`. This is a **bug in the DESFire silicon** (Adam
confirmed - NXP got 0x08/0x80 the wrong way round); RFIDIOt reports it faithfully.

Make every emulation/relay tool cater for it so a cloned/relayed random-UID DESFire
behaves like the real card and nothing silently "corrects" the byte:
- `emulateuid.py` / `relayuid.py` - when cloning (`auto`) a card UID, pass the 4-byte
  `0x80..` UID through unchanged; `random` mode already fabricates `0x08`+random (the
  ISO-correct marker, honouring the "80 byte on the front" note) - document that an
  emulated DESFire would really use `0x80`, and consider a flag to emit `0x80`+random
  to match DESFire exactly.
- `relayuid.py` relay path - a random-UID DESFire changes UID every select; the
  emulator presents ONE fixed UID for the session, so the relayed UID won't match a
  fresh read of the real card. Note this (it's inherent to random UID), and when
  cloning, clone the UID seen at relay-start.
- `pn532emulate.py` / `pn532mitm.py` - same: pass a `0x80`-prefixed UID through
  untouched; don't assume `0x08` is the only random marker.
- Add a short note wherever UID validity is checked so `0x80` isn't rejected/normalised.
See Claude memory `desfire-random-uid-08-80-bug`.

## 19. DESFire EV2 / EV3 (needs an EV2 / EV3 card)
The EV1 feature set in section 1 is complete and hw-verified. The next generations
add their own secure messaging and commands - needs the matching silicon to implement
and test (our card is an EV1, HW major 0x01; EV2 = 0x12, EV3 = 0x33).

**EV2** (on top of EV1):
- **EV2 secure messaging**: `AuthenticateEV2First` (0x71) / `AuthenticateEV2NonFirst`
  (0x77). Introduces a **Transaction Identifier (TI)** and a **command counter (CmdCtr)**
  that both feed the AES-CMAC (MAC over CmdCtr||TI||cmd||...) and the enciphered-mode IV
  (IV = E(session key, 0xA5 0x5A||TI||CmdCtr||...)). Distinct from EV1's chained-IV CMAC -
  a separate SM path alongside the legacy/EV1 ones already built.
- **Key sets**: `InitializeKeySet` (0x56), `FinalizeKeySet` (0x57), `RollKeySet` (0x55),
  `ChangeKeyEV2` (0xC6).
- **Transaction MAC files**: `CreateTransactionMACFile` (0xCE), `CommitReaderID` (0xC8),
  `GetFileCounters` (0xF6).
- **Proximity check** (relay-attack mitigation): PreparePC / ProximityCheck / VerifyPC.
- **Virtual Card Architecture** (VCA): virtual-card select + proximity check.
- EV2-only `SetConfiguration` options (failed-auth counter / PICC capabilities).

**EV3** (on top of EV2):
- **Secure Dynamic Messaging (SDM)** with mirroring (UID / read-counter / CMAC mirrored
  into a file, read over plain NDEF) - `ChangeFileSettings` SDM options.
- Enhanced/again-reworked proximity check, transaction timer, more SetConfiguration options.

When an EV2/EV3 lands: add the 0x71/0x77 auth + TI/CmdCtr SM as a new `sm` scheme in
`DESFire_Session` (the dispatch in df_apdu/df_send/df_read already branches on `sm`), then
the key-set / transaction-MAC / proximity / SDM commands on top.

## 20. HID iCLASS / Picopass support in rfidiot-cli (port from libnfc `iclasstool`)
Bring iCLASS (HID iCLASS / INSIDE Secure Picopass) functionality into RFIDIOt, as a new
`ICLASS` command group in `rfidiot-cli.py` (same standalone-primitive style as `DESFIRE`/`MF`
- each command does one thing, never auto-runs a dependency like select; see the cli-primitives
rule). The reference implementation is **`iclasstool`** (in libnfc; written by Adam Laurie) -
port its command set and crypto, crediting it in the source as we credited libfreefare for DESFire.

Protocol / transport:
- iCLASS is a 13.56 MHz Picopass card: ISO 15693-style framing with its own anticollision and
  command set, NOT the ISO 14443-A/B path the other tools use. A PN53x over libnfc can drive it
  (that is how `iclasstool` works); `rfidiot/pynfc.py` needs the iCLASS transceive primitive
  (the right modulation/framing to send raw Picopass frames and get the answer, CRC16 as iCLASS
  uses it). Decide how it surfaces in `RFIDIOt.py` (likely a new reader method behind a
  `READER_LIBNFC` branch, as with the other raw paths).
- It should also work on any **PN5xx reader we have register-level control over** (e.g. a PN5180,
  or a PN512/PN53x driven by raw register access): iCLASS just needs the RF analogue/framing
  registers set for the Picopass modulation (subcarrier, bit rate, coding) and then raw frame
  transceive with iCLASS CRC16. So the iCLASS primitive should be factored so it can sit on any
  such back-end, not only libnfc - the register-poke path is the general route when a reader does
  not expose iCLASS directly. (No PN5180 RFIDIOt back-end exists yet; tie this in if/when one lands.)
- Card lifecycle commands to port: ACTALL / ACT, IDENTIFY (ASNB/anticollision), SELECT (get the
  card serial / CSN), READCHECK, CHECK (the authenticate step), READ (block), UPDATE (write block),
  PAGESEL for the 16k/8-page cards. Config/app areas: the HID config block, the key/epurse blocks.

Crypto / keys (the hard part - from `iclasstool`):
- Legacy iCLASS: the proprietary iCLASS cipher with the HID master key, Kd (debit/standard
  area) and Kc (credit), **key diversification** per CSN, and the **elite / high-security**
  ("custom key") variant. Port the diversification + the CHECK (authenticate) MAC exactly as
  `iclasstool` does it.
- iCLASS SE / SR / SEOS are a different (AES / Secure Element) generation - scope them separately;
  start with legacy iCLASS + Picopass, note SE/SR/SEOS as follow-up (like the DESFire EV2/EV3 split).
- Never commit real site/HID keys or captured card data (same rule as passport MRZ / EMV PANs).

Suggested shape: `ICLASS IDENTIFY | SELECT | READCHECK | CHECK <key> | READ <blk> | UPDATE <blk> <data>
| DUMP | KEYDIV <csn>`, with per-command help (the `COMMAND_HELP` system). Needs an iCLASS card +
a PN53x (or the PN5180, section 21) to verify; add a hardware-verification entry to section 3 when porting.

Target use-case: **read the enrolled fingerprint template(s) off an iCLASS fingerprint-reader ID
card** (biometric access-control systems store the fingerprint minutiae/template in the iCLASS
app area). Once authenticated READ of the app1/app2 blocks works (stage 3), dump those blocks and
decode the template container. The template is bigger than one 8-byte block, so this exercises
multi-block reads and (on 16K/32K cards) PAGESEL for app2 - note the vendor template format is
proprietary and will need identifying from a known card.

### Authoritative corrections from the pm3 comparison (2026-10-24) - port pm3, not nfc-iclass
Compared nfc-iclass against the pm3 fork (/home/addy/work/private_pm3); pm3 is field-proven. Adopt
pm3's behaviour where they differ:
- **CRC**: nfc-iclass's CRC is WRONG for multi-byte coverage (its ~/byte-swap/^0xBC3 formula only
  coincides with the real CRC for a single byte, which is why only its single-byte READ worked). Use
  pm3 `crc16_iclass`: poly 0x1021 (reflected 0x8408), **init 0x4807**, refin/refout true, **no
  xorout**, appended **little-endian**, computed over the bytes AFTER the command byte. Verified by
  compiling pm3's crc16.c: block byte 0x01 -> FA22 (both agree); 9x0x11 -> pm3 B24A vs nfc D344 (differ).
- **Command opcodes** (pm3 protocols.h): HALT 0x0, SELECT 0x81, PAGESEL 0x84, CHECK 0x05, READ4 0x06,
  UPDATE 0x87, READCHECK 0x88 (debit)/0x18 (credit), ACTALL 0x0A, READ/IDENTIFY 0x0C, ACT 0x0E,
  ANTICOLL 0x0F. Reader handshake: ACTALL(0A) -> IDENTIFY(0C 00 + CRC 7333) -> SELECT(0x81 + 8 CSN)
  -> READ conf blk1 (0C 01 FA22) -> READ AIA blk5 -> READCHECK(88/18 blk2)->8-byte e-purse.
- **A raw-frame port must do its OWN ACTALL/IDENTIFY/SELECT handshake** - nfc-iclass offloads it to
  libnfc's NMT_ISO14443BICLASS mode (which is exactly the path giving -20 RF errors on our PN532-over-
  UART, and -6 timeout on the SCL3711/PN533 which can't modulate iClass at all). Don't rely on the
  reader's built-in iclass mode; drive raw frames (InCommunicateThru / register-level on the PN5180).
- **Auth**: CHECK = [0x05][nR=00000000][readerMAC(4)] (9 B, nR=0); reader MAC over cc||nR. Keytype
  0x88/0x18. pm3 doesn't verify the returned TMAC (relies on NAK); nfc's extra TMAC check is harmless
  while nR=0.
- **UPDATE bug in nfc-iclass**: it ALWAYS does MAC then appends a CRC -> 16-byte frame. For a SECURE
  tag the frame must be [0x87][block][8 data][4 MAC] = 14 B, NO CRC (this spurious CRC is almost
  certainly nfc's unexplained "UPDATE doesn't work", its own TODO). Only NON-secure/perso tags use
  [0x87][block][8 data][2 CRC], no MAC. Never append a CRC after a MAC.
- **Crypto**: port pm3's loclass (client/src/loclass/ ikeys.c + cipher.c incl. doMAC_N; cipherutils.c)
  - same holiman/loclass lineage as AdamLaurie/loclass but maintained and complete. Ship pm3's
  self-test vectors to validate: testMAC (div_key E033CA419AEE43F9, cc_nr FE FF.., MAC 1D49C9DA) and
  doKeyTests. Default debit key AE A6 84 A6 DA B2 32 78.
- **Extras to add as budget allows**: per-command retries + strict length checks; READ4 (4 blocks at
  once); PAGESEL for AA2/16K/32K (nfc can't reach app2/second book); real two-stage e-purse credit
  (DEAD code in nfc); SE/SR/SEOS + SIO/PACS parsing; default/elite key dictionaries.

### Progress (2026-10-24, in progress)
- **CRYPTO DONE + self-test-validated offline** (`rfidiot/loclass.py`, `python3 -m rfidiot.loclass`):
  the iClass cipher + MAC (doMAC/doMAC_N/doReaderMAC), CRC16, standard key diversification
  (hash0 + DES), and ELITE diversification (permutekey/hash1/hash2/divkey_elite). All match pm3's
  vectors: MAC 1D49C9DA, CRC 0C007333/0C01FA22, hash0 x5, DES D6AD3CA619659E6B, permutekey
  8A0DB988BBA790EA, the HS key table. The hard part is finished without a card. Ported from pm3's
  loclass (holiman/loclass lineage), credited in the source.
- **Raw-frame read+auth layer DONE + HW-VERIFIED on a PN532 (2026-10-24)** - `pynfc` gained
  `iclass_transceive` + `iclass_readblock` / `iclass_readcheck` / `iclass_check` / `iclass_authenticate`
  (loclass frames over `nfc_initiator_transceive_bytes`, as nfc-iclass does, but with loclass's CORRECT
  CRC). `iclass.py -f <dev>` selects a `LibnfcIClass` backend: selectICLASS -> read public blocks; for app
  blocks it diversifies each public default key (loclass.diversifyKey, CSN reversed) and does
  READCHECK->doReaderMAC->CHECK. **Verified end-to-end**: `iclass.py -f pn532_uart:/dev/ttyUSB0 DUMP`
  read the full card (public + authenticated HID app, identical to the OMNIKEY), and `DECRYPT` decoded the
  PACS/Wiegand - auth uses OUR loclass diversification of the public default Kd (no reader key slot). This
  proves loclass's cipher/MAC/diversification against a real card.
- **`rfidiot-cli` ICLASS group DONE + HW-VERIFIED, BOTH backends (2026-10-24)** - standalone primitives
  (no auto-SELECT): `ICLASS SELECT | READ <blk> | DUMP | AUTH ... | DECRYPT`, chained in one run.
  Dispatches on reader type: **libnfc** (`-f`, card.nfc.iclass_*, host-side loclass; AUTH
  `[DEBIT|CREDIT] [ALL|<16hex>]` diversifies the default Kd) and **OMNIKEY** (`-r`, PC/SC escape via
  `card.pcsc_connection.control(0x42000C21,...)` + the secured session; AUTH `[SLOT <hex>]`, default slot
  0x21). OmnikeyIClass refactored to take a `control_fn` so it runs on rfidiot-cli's existing connection
  (no own PC/SC context); the OMNIKEY instance + CSN are stashed on `card` for the run. Live-verified on
  BOTH backends: PN532 (`-f`) and OMNIKEY (`-r 1`) each do SELECT/AUTH/READ/DUMP/DECRYPT and decode the
  PACS/Wiegand. (OMNIKEY reads ~one secured session per physical card placement - re-present between runs.)
  rfidiot-cli -> v3.1j. Still to add: UPDATE/write, PAGESEL for 16K/32K, elite-key attempts.
- `pynfc.selectICLASS` does Type-B-wake-then-iClass (correct, matches nfc-iclass). **Reader caveat**:
  iClass needs a reader that can modulate it. The SCL3711/PN533 CANNOT (select = -6 NFC_ETIMEOUT); the
  FIRST Hailege PN532 module also couldn't (dud/clone - 14443A worked, iClass -6 on 15+ tries). A
  **second PN532 module works** (on pn532_uart:/dev/ttyUSB0) - NB these modules have an interface-mode
  DIP switch: set it to **UART/HSU** or libnfc can't even open it (`pn53x_check_communication error`).
  The PN5180 (TODO §21) remains the natural register-level iClass reader for when more RF control is needed.

### OMNIKEY CardMan 5321 path - **WORKING / HW-VERIFIED 2026-10-24** (`iclass.py` + `rfidiot/iclass_omnikey.py`)
The test card is legacy iCLASS "DL" (dual-tech; CSN/credential redacted - real captured card data is not
committed, same rule as passport MRZs / EMV PANs). Only the
OMNIKEY reads it (SCL3711/PN533 can't modulate iCLASS, PN532-over-UART coupling marginal). iCLASS on the
OMNIKEY is NOT plain PC/SC (FF-storage cmds are MIFARE-only -> 6981) - it needs the proprietary
SCardCLICCTransmit escape. Reverse-engineered the modern-driver form and implemented it in Python (no
libsyncapi, no 32-bit, no sudo). See memory [[iclass-port]].
- Driver: **HID `ifdokccid` 4.3.x** must own the reader (deconflict libccid: remove 076b:5321 from
  ifd-ccid's Info.plist so ifdokccid claims it); pcscd running. libccid has no escape for this reader.
- **Escape transport (WORKING)**: `SCardControl(0x42000C21, buf)` where
  `buf = [0xF7] + len(apdu) as 8-byte little-endian + apdu`, zero-padded to **263** bytes (0x107).
  (This is what HID's 64-bit libsyncapi 1.0.1 sends; ULONG is 8 bytes on LP64, hence the 8-byte length -
  the earlier 5-byte `[0xF7,len,0,0,0]` form and control code 0x42000001 were WRONG and gave "Feature not
  supported".) Reply = `<data><SW1><SW2>`. Done from pyscard in 64-bit Python.
- Commands: Select Page 80/84 A6 (P2 04/08/0C -> CSN/config/AIA directly); Authenticate 84 88 (P2=key
  slot); Read 80/84 B0 (P1 blk MSB, P2 LSB, Le 08). CLA 80 = plain (public blocks); CLA 84 = secured
  (3DES-EDE2-CBC + single-DES-CBC-MAC) - **mandatory for READ of the HID application**.
- **Secured read flow (WORKING)**: reset card -> Manage Session `84 72 00 01 08 00*8` -> Authenticate
  `84 88 00 21 00` (reader slot 0x21 = pre-loaded default HID Kd) -> Read `84 B0 00 <blk> 00 08`.
  **Do NOT re-Manage-Session after Authenticate** (that desyncs the session -> 6982). Secured wrapping
  ported from ColdHeat `SCardCLICCTransmitS`; public-domain KCUR session keys: read
  `A596154AB73CD8941F5678F5E3F1DF73`, read/write `B497CA728A8066DAC32E5B858C2C7028`.
- **Verified**: `iclass.py DUMP` read the whole 2K card incl. the secured HID app - blk0 CSN, blk1 config,
  blk2 e-purse, blk3/4 Kd/Kc (FF), blk5 AIA, blk6 HID app header, blk7-9 the encrypted HID credential,
  rest FF (real block values redacted - captured card data). `iclass.py DECRYPT` then 3DES-decrypts blk7
  and decodes the PACS/Wiegand (facility + card number) - validated on the real credential. Commands:
  `iclass.py IDENTIFY|DUMP [start end]|READ <blk>|DECRYPT|... SLOT <hex>`. HARDWARE: OMNIKEY CardMan 5321
  (076b:5321) contactless slot,
  ifdokccid 4.3.3, legacy iCLASS 2K card.
- **Quirk**: after a secured session the card's RF session desyncs (every cmd, even standard, -> 6982);
  a software power-cycle (UNPOWER+reconnect) doesn't always clear it - **physically remove/re-present the
  card** (or replug the reader) to recover. Documented in the tool `-h` and module docstring.
- **Fingerprint-reader card finding**: this is a standard HID access **credential** card (2K), NOT a
  fingerprint-template store - 2K is far too small for a template; biometric readers keep templates in
  their own DB keyed by the credential in blk6-9. (So the original "read the fingerprint off the card"
  use-case doesn't apply to a 2K credential card; a template would live on a 16K/32K card in app2.)

Remaining / follow-ups:
- **DONE**: `iclass.py DECRYPT` 3DES-decrypts the app1 credential (blk6-0x12) and decodes PACS/Wiegand
  (H10301 26-bit, Corporate 1000 35-bit, H10304 37-bit; raw bits otherwise). Crypto + decode validated by
  round-trip (synthetic FC=123/CN=45678). The 16-byte HID transport key is NOT shipped (same rule as
  passport MRZs) - supply via `-k <32hex>`, `$RFIDIOT_ICLASS_DECRYPTKEY`, or
  `~/.rfidiot/iclass_decryptionkey.bin` (pm3 name/location). NOT yet run against the real card (needs the
  key + a fresh card placement). Software card-reset is a dead end (MS stays SW=0000 after fresh PC/SC
  context, RF-control escapes c08/c0d, UNPOWER/EJECT/RESET) - a physical cycle per secured session is
  required; retest DECRYPT live once a key is on hand.
- **Keys** (added 2026-10-24): `rfidiot/iclass_default_keys.dic` bundles the GENUINELY-PUBLIC iCLASS
  default AUTH keys (default Kd `AEA684A6DAB23278`, PicoPass/SAGEM/loclass-demo keys etc., mirrored from
  pm3's open `iclass_default_keys.dic`); load via `rfidiot.loclass.load_keys()`. These are for the
  raw-frame/loclass path (the OMNIKEY path auths from slot 0x21). NOT bundled (per the no-keys rule and
  matching pm3): the big elite-key collection, and the leaked HID 3DES **decryption** key - the latter is
  machine-local only (`~/.rfidiot/iclass_decryptionkey.bin`, user-supplied; `.gitignore` guards it). See
  `~/.rfidiot/README.txt`.
- Load Key (84 82) to push a **loclass-diversified** custom key into a reader slot for non-default-key
  cards (the loclass crypto + `load_keys()` dictionary are ready); currently only the default-key
  slot 0x21 is wired.
- 16K/32K cards: PAGESEL (84 A6 with page/book) for app2 - needed for larger app areas / templates.
- Deeper integration: fold the escape + secured session into the RFIDIOt reader abstraction
  (`self.pcsc_connection.control(0x42000C21, ...)` on the READER_OMNIKEY path) and expose as
  `rfidiot-cli` ICLASS commands, so it shares reader selection with the rest of the toolkit. Currently
  `iclass.py`/`iclass_omnikey.py` auto-find the OMNIKEY contactless slot standalone.
- The raw-frame PN53x/PN5180 path (above) is still the dependency-free route for readers we have register
  control over; the loclass command-frame builders are ready for it.

## 21. NXP PN5180 reader back-end (`READER_PN5180`) - **hardware on hand**
Add the NXP **PN5180** as a supported reader. The PN5180 is a high-performance NFC frontend
(ISO 14443-A/B to 848 kbit/s, ISO 15693 / ICODE, ISO 18092 / FeliCa) controlled at the
register level over **SPI** (with a BUSY line) - not USB CDC like the TWN4/Chameleon. Because we
drive its RF registers directly, it is the natural home for the iCLASS / Picopass work in
section 20 (iCLASS needs custom RF framing registers, which the PN5180 exposes). A reader is on
hand to develop against.

Shape (mirror `rfidiot/pytwn4.py` / `pychameleon.py`):
- New `rfidiot/pypn5180.py` with the PN5180 instruction set: `WRITE_REGISTER` /
  `WRITE_REGISTER_OR_MASK` / `WRITE_REGISTER_AND_MASK`, `READ_REGISTER`, `WRITE_EEPROM` /
  `READ_EEPROM`, `LOAD_RF_CONFIG`, `RF_ON` / `RF_OFF`, `SEND_DATA` / `READ_DATA`,
  `SWITCH_MODE`, `MIFARE_AUTHENTICATE`. Poll BUSY between transfers.
- New reader-type constant `READER_PN5180` in `RFIDIOt.py`, with dispatch branches for
  select / APDU / transceive (as the other reader types). `LoadRFConfig` picks the TX/RX
  config per protocol from EEPROM; for protocols without a stock config (iCLASS/Picopass)
  set the registers by hand - the general register-control route noted in section 20.
- Transport: the board on hand (RAKSTORE/generic PN5180, Amazon B0C1SXFG8Z) is a **bare SPI
  module, no onboard USB** - the standard PN5180 header (RST, NSS/CS, MOSI, MISO, SCK, BUSY,
  GPIO, IRQ, AUX, 5V, 3V3, GND), 5V supply with on-board 3.3 V logic. **Chosen host route:
  an FT232H USB bridge driven by `pyftdi`** (MPSSE), on the current Linux dev host (no GPIO
  header of its own). Details for the back-end:
    - SPI via `pyftdi.spi.SpiController` on the FT232H MPSSE pins: SCK=ADBUS0, MOSI=ADBUS1,
      MISO=ADBUS2, NSS/CS=ADBUS3 (a `SpiController` CS line). PN5180 SPI mode 0, MSB-first;
      the PN5180 wants NSS to frame each command AND each response as a separate transfer with
      BUSY low at the start - so drive NSS deliberately around the BUSY handshake rather than
      relying on per-byte auto-CS.
    - GPIO via the FT232H's remaining pins (`pyftdi.gpio` / the SpiController's GPIO port):
      **BUSY** (input, poll - must be low before a command and read the response only after it
      goes low→high→low per the PN5180 flow), **RST** (output, active low), optionally **IRQ**
      and the board **GPIO/AUX**. Fix a pin map (e.g. BUSY=ADBUS4, RST=ADBUS5, IRQ=ADBUS6).
    - `pyftdi` is an optional, lazily-imported dep (like pyserial); needs libusb + an FT232H
      udev rule for non-root (document in `linux/`, as with the PN53x blacklist/udev rule).
    - Selection: `-l` / a connstring carries the FTDI URL (e.g. `ftdi://ftdi:232h/1`) and, if
      not fixed in the driver, the GPIO pin map.
  (A Linux `spidev` + GPIO route on an SBC is the obvious alternative if an FT232H isn't to
  hand, but FT232H/pyftdi is the one to build.)

Scope / order:
1. Bring-up: open, reset, read the firmware/EEPROM version, RF on/off.
2. ISO 14443-A: REQA/anticollision/select, RATS + T=CL, so IDENTIFY / APDU / ChAP / mrpkey work.
3. ISO 15693 and then iCLASS / Picopass (section 20) via custom RF config.
4. ISO 14443-B; MIFARE Classic via `MIFARE_AUTHENTICATE`.
- Card-emulation (target) mode is secondary: the PN5180 is primarily a reader, and its AutoColl
  has the same hard-wired first-UID-byte limit noted for emulation in section 17 / the emulation
  notes - treat emulation as a later, separate step if at all.
- Add a hardware-verification entry to section 3 as each layer comes up.

### Bring-up log (2026-10-25) - FT232H wired to a PN5180 board; BLOCKED on the board, not the code
Wired an FT232H (0403:6014) to a generic PN5180 board (header: +5 +3.3 RST NSS MOSI MISO SCK BUSY GND GPIO
IRQ AUX REQ) per the pin map (SCK=AD0 MOSI=AD1 MISO=AD2 NSS=AD3 BUSY=AD4 RST=AD5). The board **never answered
SPI** (all reads 0xFF) despite exhaustively verifying everything on our side. Findings worth keeping:
- **FT232H SPI engine is GOOD** - a jumper AD1<->AD2 + full-duplex `port.exchange(pat, duplex=True)` echoes
  every pattern. (NB a half-duplex `exchange(out, readlen)` does NOT echo a loopback - use duplex=True.)
- **pyftdi SpiController GPIO quirk (FIXED in pypn5180.py)**: putting an INPUT pin (BUSY/AD4) in the GPIO
  `set_direction` mask makes its read come back stuck-high; only put the OUTPUT (RST) in the mask and read
  BUSY as an unmanaged pin. This caused the first "BUSY stuck high".
- **RST drive over the SpiController GPIO (AD5) is unreliable** - the write didn't reliably pull AD5, so the
  PN5180 sat in reset (RST measured 0.2 V) and returned all-FF. Tying RST high (->3.2 V) released it (BUSY
  idle low). Recommend a hardware pull-up / tie-high on RST, or driving it from a dedicated FTDI GPIO, not
  the shared SpiController port. Code comment added in reset().
- **Power**: the board needs a real 3.3 V rail. Feeding only signal lines gives a ~2.9 V phantom (I/O ESD
  diodes) and nothing works; feed +5 into the board reg or +3.3 direct (with COMMON GROUND - that was an
  early miss) for ~3.2-3.3 V.
- **Still 0xFF after** all of: RST tied high, both MOSI/MISO orientations, all 4 SPI modes, 50k-1M Hz,
  continuity beeping on all four SPI lines. A **short during wiring knocked the FT232H off the USB bus once**
  - that event may well have damaged the PN5180's SPI (chip still draws power / idles BUSY but the interface
  is dead), or the board is a dud. **Needs a known-good PN5180 board** to continue; the scaffold + FT232H
  SPI are proven, so a working board should enumerate (version read) quickly.
- iCLASS does NOT depend on this: it's working via the PN532 (-f) and OMNIKEY (-r) already. PN5180 is an
  extra back-end / the register-level RF route.
- **CODE VINDICATED (2026-10-25)**: ran the known-good reference driver **captainbeeheart/pypn5180** (its
  HAL uses pyftdi SpiController, full-duplex exchange, a 5ms delay instead of BUSY, and - tellingly - NO
  software reset) directly against this board, patched only for the FT232H URL (ftdi://ftdi:232h/1) +
  Py3.14 `is`->`==`. It returns the **IDENTICAL all-0xFFFF** - plain and after a reset pulse, at 50k and
  1M Hz. Two independent drivers behaving the same => the fault is the **board/reset, not our pypn5180.py**.
  (We'd already copied its full-duplex read into ours.) The reference's own fix for this exact symptom is
  its Issue #2: a **MANUAL reset-pin pulse** made the version read valid - software reset over FT232H is
  unreliable in BOTH drivers. So to finish: a **known-good PN5180** (this one likely died from the wiring
  short) wired with a **hardware RST pull-up** so a reset can actually be delivered (software AD5 reset via
  the SpiController GPIO did not take), or a manual RST pulse on a live board.


## 22. PN532 over SPI via FT232H/pyftdi (`READER_PN532SPI`) - **hardware on hand**
The generic PN532 breakout modules (the working Hailege one, section 20's reader notes) expose
**SPI** as well as UART/I2C, selected by the on-board interface DIP switch (UART/HSU = the mode we
drive today over `pn532_uart:/dev/ttyUSB0`). Add a PN532-over-SPI back-end driven from a PC through
an **FT232H + pyftdi**, sharing the exact SPI/GPIO plumbing being built for the PN5180 (section 21) -
so one FT232H can drive either chip. This gives a second, UART-adapter-free way to reach the PN532
(the one that *can* modulate iCLASS), and - because it is still a PN532 - it inherits the libnfc-free
raw-frame iCLASS path (`pynfc.iclass_*` / section 20) and the emulation/relay capabilities.

Why it is NOT just "libnfc over SPI": libnfc's `pn532_spi` driver wants a kernel `spidev` (an SBC
like a Pi), not an FT232H on a PC. So this is a native back-end that speaks the **PN532 host command
protocol directly over pyftdi SPI** (the same commands the `pynfc.CCIDDev` raw path already issues -
GetFirmwareVersion 0x02, SAMConfiguration 0x14, InListPassiveTarget 0x4A, InDataExchange 0x40,
InCommunicateThru 0x42, RFConfiguration 0x32), not through libnfc.

Shape (mirror `pypn5180.py`; factor the shared FT232H bits out of it):
- Factor a small **`pyftdi` SPI+GPIO helper** out of `pypn5180.py` (open the FTDI URL, a SpiController
  port, the GPIO port) and reuse it here, so PN5180 and PN532-SPI share one FT232H abstraction.
- New `rfidiot/pypn532spi.py` with the **PN532 SPI link layer**. Gotchas to get right:
  - **Bit order is LSB-first** on the PN532 SPI bus (the classic PN532-SPI trap) - either ask pyftdi
    for LSB-first or bit-reverse every byte in software.
  - **SPI status/data framing**: lead each transfer with the SPI command byte - `0x01` data-write,
    `0x02` status-read (poll bit0 = ready), `0x03` data-read - wrapping the normal PN532 frame
    (`00 00 FF LEN LCS TFI=D4 CMD ... DCS 00`). Handle the 6-byte **ACK** frame and the ready poll
    (SPI has no IRQ wait like UART; poll status, or use the IRQ GPIO if wired).
  - Pin map on the FT232H: SPI on AD0-AD3 (SCK/MOSI/MISO/CS) + optional **IRQ** on a spare GPIO;
    PN532 at 3V3 logic. (SPI mode 0.)
- New `READER_PN532SPI` constant + dispatch in `RFIDIOt.py` (select / APDU / transceive / the iCLASS
  `iclass_*` transceive), selected like the PN5180 (`-R READER_PN532SPI`, FTDI URL via `-l`, e.g.
  `ftdi://ftdi:232h/1`; or a `pn532_spi:ftdi://...` connstring).
- Reuse the existing PN532 raw-command helpers where possible (the `CCIDDev._pn532` command builder in
  `pynfc` already frames PN532 host commands for the CCID path - lift/share the framing, swap the
  transport for pyftdi SPI).
Scope/order: bring-up (GetFirmwareVersion over SPI) -> SAMConfiguration -> InListPassiveTarget (14443-A
IDENTIFY) -> InDataExchange/InCommunicateThru (APDUs, T=CL) -> iCLASS via the raw-frame path.
Add a hardware-verification entry to section 3 when it comes up.


## 23. iCLASS relay (relayuid-style split, but NOT on a PN53x)
Relay an iCLASS/Picopass card the way `relayuid.py` (section 17a) relays EMV/ePassport: a fake card
presented to a victim reader transparently forwards its commands to a real card elsewhere and returns
the real card's answers. iCLASS auth is a challenge-response (ACTALL -> IDENTIFY -> SELECT -> READCHECK
-> card e-purse challenge -> CHECK with reader MAC -> READ), so a transparent relay works **without the
keys** - the classic relay / mafia-fraud, and the whole point when the card uses elite/custom keys you
can't clone. Legacy iCLASS has no strong anti-relay timing, so socket latency should be tolerable.

**Half of it already exists**: the card-reading end. `pynfc.iclass_*` (+ the OMNIKEY escape) and the
`loclass` frame builders (cmd_actall/identify/select/readcheck/check/read/update) are exactly what the
"card end" forwards.

**The blocker is the emulator end**: unlike relayuid, the PN53x CANNOT be the fake card here - iCLASS is
NOT ISO 14443, it is an ISO 15693-family modulation with its own anticollision, and the PN53x AutoColl /
target mode is 14443-A (+ FeliCa/DEP) only. The PN5180's card/target mode is 14443/ISO-DEP too. So the
fake-card endpoint needs **iCLASS card-emulation hardware - a Proxmark3 (`hf iclass sim`)** or equivalent.

Shape (mirror relayuid's split): 
- **Card end** = our PN532 (`pn532_uart`/future `pn532_spi`) or OMNIKEY running the `iclass_*` reads,
  with a socket agent (like relayuid's `-S <port>`) that accepts raw iCLASS command frames and returns
  the real card's replies.
- **Emulator end** = a Proxmark3 in iCLASS sim mode, relaying the reader's frames over the socket to the
  card end (needs a pm3 sim/relay mode or a small bridge on the pm3 client).
- Transparent frame relay (no crypto): ACTALL/IDENTIFY/SELECT/READCHECK/CHECK/READ/UPDATE pass straight
  through; the CSN the emulator advertises must match the real card (diversification is tied to it).

NB for KNOWN-key cards (default/elite we hold) a relay is unnecessary - just read + clone/emulate the
credential (dump PACS -> blank iCLASS, or pm3 `hf iclass sim`). Relay's value is the key-less case.
Scope this as a later item; it depends on an iCLASS-capable emulator (pm3), which the PN53x/PN5180 are
not. Add a hardware-verification entry to section 3 if/when built.

## 24. ISO 15693 / NXP ICODE command set - **[built + hw-verified on Proxmark3 RDV4]**
Verified on a Proxmark3 RDV4 (latest Iceman) against an ICODE SLIX2: INVENTORY, INFO,
READ (single + multiple), DUMP, SECURITY, WRITE (addressed; reversible test), and
SIGNATURE with **originality verification** (ECDSA/secp128r1 against NXP's public key -
reports GENUINE; offline self-test vector in `iso15693.selftest()`). The `hf 15 raw`
parser was confirmed against the real client output; writes need ADDRESSED mode (the
driver auto-inventories for the UID). Block READ/WRITE/DUMP are wired through
`card.readblock()`/`writeblock()` (new READER_PROXMARK branches), so they also run on a
PC/SC storage-card reader (OMNIKEY FF B0/FF D6) - verified both ways; the native-only
commands (INFO/SECURITY/EAS/AFI/DSFID/SIGNATURE/…) stay Proxmark-only. As a side effect
the legacy `DUMP`/`WRITEHEX` commands now work on the Proxmark too. Remaining:
persistent-session for the SLIX2/DNA password handshakes, and the other-reader backends
(below).

Reader-agnostic ISO/IEC 15693 + NXP ICODE native command layer:
- `rfidiot/iso15693.py` - protocol logic only (request flags, CRC-16/X-25, frame
  builders for the whole 15693 command set + the ICODE customs, response parsers,
  an `ISO15693` driver class, and an offline `selftest()`). Drives an `rfidiot.card`
  like `pace.py` does; no hardware needed to exercise the builders/parsers
  (`python3 -m rfidiot.iso15693`, or `ISO15693 SELFTEST` in rfidiot-cli).
- `card.iso15693_transceive()` in `RFIDIOt.py` - the reader-dispatch seam.
- `rfidiot/pyproxmark.py` + `READER_PROXMARK` - first transceive back-end, driving the
  Proxmark3 (Iceman) `pm3` client's `hf 15 raw`. RFIDIOt builds the frames; the PM3 is a
  raw transceiver.
- `rfidiot-cli.py` `ISO15693`/`ICODE` command group (per-command help, RAW/CUSTOM escape
  hatches for the long tail).

Verification / follow-ups (need the hardware):
- **Flash latest Proxmark firmware**, then verify `ISO15693 INVENTORY/INFO/DUMP/SECURITY`
  against the ICODE SLI (UID E004010822A02035). The one genuinely untested piece is
  `pyproxmark._parse_raw_response` - the `hf 15 raw` output format drifts between Iceman
  releases; run any command with `-d` to dump the raw client text the parser is fed, and
  adjust the anchor/fallback if a release prints differently.
- Decide one-shot vs persistent `pm3` session: the current back-end runs one `pm3 -c`
  per transceive (fine for the stateless inspect/validity commands). The SLIX2/DNA
  password handshakes (`RANDOM` -> `SETPWD`, `PRIVACY`, `DESTROY`) need the field held
  across frames in one client session - wire a persistent client (or batch with `;`)
  before relying on those.
- **Other readers** (user has a 2nd reader to bring home): the libnfc/PN53x and PC/SC
  branches of `iso15693_transceive` raise a clear "not wired" message today. PN532/533
  have no native 15693; a PC/SC reader that implements v2 Part 3 transparent session
  (e.g. ACR1252U) is the realistic PC/SC path. The OMNIKEY 5321 driver does NOT expose
  transparent exchange (only storage-card read/write - confirmed), so native 15693 is
  unreachable there.
- ICODE DNA AES mutual auth (the crypto side of the DNA command set) is out of scope for
  this first cut - `READ_CONFIG`/`WRITE_CONFIG`/`PICK_RANDOM_ID` codes are defined but the
  AES challenge-response flow is not implemented.
- **Extend the Proxmark back-end beyond 15693**: `pyproxmark`/`READER_PROXMARK` currently
  wires up only the native ISO 15693 / NXP ICODE path (`hf 15 raw`). The Proxmark3 itself
  is a full LF+HF platform (125 kHz LF, ISO 14443-A/B, MIFARE, iCLASS, Hitag, sniffing,
  standalone modes, ...). Driving those via the client (`hf 14a raw`, `hf mf`, `lf ...`,
  `hf iclass ...`) would let the back-end serve the 14443/7816/MIFARE/LF tools too - a
  sizeable but natural follow-on now the client-transport plumbing exists.

## 25. PC/SC OMNIKEY (CardMan 5321) retrofits
Issues found while bringing up the ISO 15693 work on the OMNIKEY 5321; deferred
here rather than fixed inline.
- **Direct-CCID `select()` crash without pyscard - [DONE, verify/commit]**: the raw
  `-r ccid[:bus:dev]` path (no pcscd) went through the `READER_PCSC` `select()`, which
  unconditionally referenced the `smartcard` module (`_pcsc_wait_present` and
  `smartcard.Exceptions.*`), so it `NameError`ed when pyscard wasn't installed - exactly
  the config that path is meant to serve. Fixed by aliasing the pyscard exception classes
  (with no-pyscard fallbacks) and gating `_pcsc_wait_present()` on `ccid_spec is None`
  (VERSION 3.1s). Confirm it's committed with a regression note.
- **Native ISO 15693 commands are unreachable on the 5321**: the HID `ifdokccid`
  contactless driver exposes only the PC/SC storage-card abstraction (UID via `FF CA`,
  Read/Write Single Block via `FF B0`/`FF D6`). PC/SC v2 Part 3 **transparent session**
  (`FF C2 ...`) is NOT supported - probed and returns `Transaction failed (0x80100016)`,
  as do `FF FE`/`FF 30` escape guesses. So `card.iso15693_transceive()` cannot be wired
  to the OMNIKEY via SCardTransmit. Possible (low-priority, likely dead-end on Linux)
  retrofit: the OMNIKEY proprietary contactless API via `SCardControl` escape
  (CM_IOCTL / OKCS-style IOCTLs) - undocumented for Linux/ifdokccid. A PC/SC reader that
  *does* implement transparent session (e.g. ACR1252U) is the realistic PC/SC backend.
- **Coarse tag typing - [DONE, hw-verified]**: the 5321's storage-card ATR reports the
  whole ICODE SL2 family as PIX `0014`; it cannot send Get System Information for the IC
  reference. Fixed two ways: the `PCSC_NAME` `0014` entry is relabelled "ICODE SLI/SLIX/
  SLIX2" (accurate family), and `pcsc_iso15693_variant()` adds a read-only memory-size
  probe (the reader errors past end-of-memory) that narrows 80-block SLIX2 vs 28-block
  SLI/SLIX - shown in IDENTIFY as "(memory size: ICODE SLIX2 (80 blocks))". Verified on
  two SLIX2 cards. SLI vs SLIX (same 28-block memory) still can't be separated on PC/SC.
- **Contactless slot discoverability**: the contactless interface only appears as a 2nd
  PC/SC slot (`-r 1`) once HID's proprietary `ifdokccid` driver is installed (libccid
  drives the contact slot only). Worth a line in the README/install notes.
