# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

RFIDIOt is a collection of Python tools and a shared library for exploring RFID/NFC
technology (author: Adam Laurie, http://rfidiot.org/). The repo is a research toolkit:
a single reader-abstraction library plus many small, self-contained command-line
scripts that each perform one RFID task (read/write/clone tags, dump MIFARE, read
ePassports, read contactless EMV cards, brute-force keys, emulate cards, etc.).

**This is Python 3.** `master` is now the Python 3 toolkit; the original Python 2.7
code is archived on the `python2.7` branch (tag `v1.0-python2.7`). The initial Python
3 release is tagged `v1.0-python3`. Run everything with `python3`. Do not reintroduce
Python 2 idioms. The Python 3 port was largely the work of Pete Shipley (evilpete).

## Install / build / run

```sh
pip install -r requirements.txt     # pycryptodome, pyscard, Pillow, pyasn1, pyserial
sudo python3 ./setup.py install     # installs the 'rfidiot' library + scripts
```

Some tools need extras: `mrpkey.py` uses Pillow (PIL) to display passport photos and
`openssl` for certificate handling; `passiveauth.py` uses `openssl` for all
certificate/CMS handling (no third-party crypto lib);
`jcoptool.py` needs `pyasn1`. libnfc must be installed (shared library) for libnfc
readers; PC/SC readers need the daemon + CCID driver and the daemon running
(`sudo apt install pcscd libccid pcsc-tools` on Debian/Ubuntu). The PC/SC path
handles both T=0 and T=1 cards. Note: the OMNIKEY CardMan 5321's contact slot works
with libccid, but its contactless interface needs HID's proprietary driver
(ifdokccid); once installed the contactless appears as a second PC/SC slot (`-r 1`).

There is no unit-test suite and no CI. The `test*.sh` scripts are hardware
smoke-tests against a physically-connected reader. The `Makefile` only automates
uploading JavaCard applets via `gpshell` — it does not build the Python code.
`mrpkey.py -n TEST` reproduces the ICAO 9303 BAC/secure-messaging worked example with
no reader, which is the quickest way to sanity-check crypto changes.

Run any tool directly against an attached reader, e.g.:

```sh
python3 readtag.py                          # default reader (from config)
python3 rfidiot-cli.py -f 0 SELECT DUMP 00 0f   # libnfc device 0
python3 mrpkey.py -g -f 0 <MRZ-key>         # read an ePassport over libnfc
```

Reader selection: `-R READER_*` picks a reader type; `-f <n>` selects libnfc device
`<n>` (implies `READER_LIBNFC`); `-r <n>` selects a PC/SC reader; `-N` lists libnfc
devices, `-L` lists PC/SC devices. `-h` on any tool prints the full option list.

## Architecture

Three layers:

1. **`rfidiot/RFIDIOt.py`** — the `rfidiot` class (the whole library). It abstracts
   every supported reader behind one API and implements the protocol logic (ISO 7816
   APDUs, MIFARE Classic/Ultralight, ISO 14443 A/B, Hitag, 125 kHz LF tags, ICAO 9303
   ePassport BAC/secure messaging). Reader dispatch is `if self.readertype ==
   self.READER_*` branches throughout — the reader-type constants (`READER_ACG`,
   `READER_PCSC`, `READER_LIBNFC`, `READER_FROSCH`, `READER_ANDROID`, `READER_DEMOTAG`,
   `READER_CHAMELEON`, `READER_TWN4`, `READER_PN5180`, `READER_PROXMARK`, `READER_NONE`, and PC/SC subtypes `READER_ACS`/`READER_OMNIKEY`/`READER_SCM`) are
   class attributes. Adding reader support to a method usually means adding a branch.
   ISO 15693 / NXP ICODE native commands go through one such seam,
   `iso15693_transceive()` (raw-frame dispatch; Proxmark3 real, libnfc/PC-SC stubbed);
   block read/write additionally dispatch via `readblock`/`writeblock` (Proxmark native
   or a PC/SC storage-card reader), so `ISO15693 READ/WRITE/DUMP` work on both.

2. **`rfidiot/__init__.py`** — the runtime entry point every client script imports.
   On `import rfidiot` it parses `sys.argv` global options and applies config
   overrides, then exposes two module globals:
   - `rfidiot.card` — a `RFIDIOt.rfidiot` instance, built **lazily on first access**
     via a PEP 562 module `__getattr__` and cached. The reader is opened only when a
     script actually touches `rfidiot.card`, so `import rfidiot` itself has no
     hardware side effect and never exits the process (a GUI/library that imports
     the package without using a reader is not killed by an open failure — issue #35).
     Every tool accesses `rfidiot.card` inside its own try/except guard, so an
     open failure surfaces there exactly as before.
   - `rfidiot.args` — the remaining non-option command-line arguments
   Scripts consume these; they do not construct the reader themselves. NB: importing
   `rfidiot` (or any submodule, e.g. `from rfidiot.iso3166 import ...`) runs the
   option parsing and makes `rfidiot.card` available (opened on first use) from the
   current `sys.argv`. The parser only consumes the
   global reader options it knows (`_GLOBAL_OPTS`) and passes anything else through
   into `rfidiot.args`, so a tool can define its own options on top (it then
   `getopt`s `rfidiot.args` itself — see `ChAP.py`). `-h` prints the global options
   and exits (no reader needed).

3. **Client scripts** (repo root). Standard pattern:
   ```python
   import rfidiot
   card = rfidiot.card
   args = rfidiot.args
   card.info('toolname vX')
   card.select()
   ...  # card.readblock(), card.login(), card.send_apdu(), card.nfc.sendAPDU(), etc.
   ```
   Notable tools:
   - `mrpkey.py` — flagship ePassport reader/decoder (BAC, secure messaging, DG1/DG2/…),
     with a Passive Authentication hook (see below). Add the `PACE` keyword after the
     MRZ to access the chip with PACE instead of BAC (via `rfidiot/pace.py`).
   - `rfidiot-cli.py` — general command dispatcher (`IDENTIFY`, `APDU`, `DUMP`,
     `MF AUTH/READ/WRITE/CLONE`, `DESFIRE …`, `ICLASS SELECT/READ/DUMP/AUTH/DECRYPT`,
     `SELECT`, `SCRIPT`); good reference for driving the library. The `ICLASS` group (standalone
     primitives, chained in one run) drives iCLASS over either backend: a libnfc reader (`-f`,
     raw-frame loclass) or an OMNIKEY (`-r`, PC/SC escape via `card.pcsc_connection.control` +
     the secured session — `OmnikeyIClass` takes a `control_fn` to run on the existing connection).
   - `ChAP.py` — "Chip And PIN": contact/contactless EMV reader. An ordinary client:
     it uses `rfidiot.card`, so reader selection is the standard global options
     (`-f <n>` libnfc, `-r <n>` PC/SC, `-R`); its own feature flags are parsed from
     `rfidiot.args`. Decodes the full EMV BER-TLV (PDOL-driven GPO, CVM list, etc.)
     and, with `-c`, recovers and verifies the SDA/DDA certificate chain against a
     bundled `CA_PUBLIC_KEYS` table.
     Run with no PIN argument to stay read-only (no `VERIFY`).
   - `passiveauth.py` — ePassport Passive Authentication: `passiveauth.py <EF_SOD.BIN>
     <masterlist.ml> [DG_DIR]`. Verifies DG hashes + SOD←DS signature + DS←CSCA against
     a public CSCA master list; `passive_authenticate()` returns `SAFE`/`TAMPERED`/
     `UNTRUSTED`/`None`. `mrpkey.py` calls it automatically when `$RFIDIOT_MASTERLIST`
     (or `~/.rfidiot/masterlist.ml`, `/etc/rfidiot/masterlist.ml`) is set, flagging the
     passport SAFE/UNSAFE.
   - `emulateuid.py` — emulate an ISO 14443-A UID of your choice (4/7/10 bytes) on a
     libnfc PN53x (e.g. SCL3711), beating the chip's hard-wired `08` first UID byte. The
     PN53x answers anticollision in hardware (AutoColl) from a 3-byte buffer; once AutoColl
     has activated the chip (a select plus one more command — the "priming"), it relays raw
     frames and the host answers REQA/ANTICOL/SELECT itself (as in libnfc's `nfc-emulate-uid`).
     Emulates the UID (ISO 14443-3) layer only — later commands (RATS, APDUs) are not answered.
   - `relayuid.py` — [EXPERIMENTAL] full ISO 14443-4 card emulation on a libnfc PN53x with a
     UID of your choice (or `auto` to clone a real card's UID, or `random` → `08`+random):
     builds on `emulateuid`'s raw-frame anticollision, then runs the T=CL block protocol on
     the **host** in raw target mode (answers the RATS with an ATS, handles I-blocks with
     chaining). Because the host runs T=CL, full Type 4 emulation works on a **PN533**
     (SCL3711) — the chip-does-T=CL path in `pn532emulate`/`pn532mitm` needs a PN532. APDUs
     are answered by a responder: a stub, a real card on a local reader (`-c ccid`/`eccid`/
     libnfc connstring), or — split across machines — a remote `relayuid` agent (`-S <port>`
     on the card's host, `-c tcp:HOST:PORT` on the emulator's). Verified end-to-end with an
     ePassport (BAC/DG2) and an EMV card (cert chain), single-host and over a socket. NB a
     PN533 target can wedge if the emulator is `kill`ed (SIGTERM) instead of Ctrl-C'd — then
     it needs a replug.
   - `iclass.py` — read HID **iCLASS / Picopass** cards via an **OMNIKEY CardMan 5x21**
     (pcscd + HID's `ifdokccid` driver). iCLASS is not reachable over standard PC/SC
     (MIFARE-only, returns 6981); this drives the OMNIKEY proprietary `SCardCLICCTransmit`
     escape directly — `SCardControl(0x42000C21, [0xF7]+len(8-byte LE)+apdu, padded to 263)` —
     from 64-bit Python (no 32-bit libsyncapi / libssl.0.9.8). Standalone (auto-finds the
     OMNIKEY contactless slot), not the usual `rfidiot.card` path. `IDENTIFY` (CSN/config/AIA,
     plain), `DUMP [start end]` and `READ <blk>` (secured: Manage-Session → Authenticate reader
     key slot 0x21 → Read, no 2nd Manage-Session) — secured mode is mandatory for the HID app.
     `DECRYPT` 3DES-decrypts the app1 credential and decodes PACS/Wiegand (the 16-byte HID
     transport key is not shipped — give it via `-k`, `$RFIDIOT_ICLASS_DECRYPTKEY`, or
     `~/.rfidiot/iclass_decryptionkey.bin`). The iCLASS cipher/diversification live in
     `rfidiot/loclass.py`. NB only ~one secured session works per physical card placement —
     after a read the card's RF link desyncs (everything → 6982) and software reset won't clear
     it; remove and re-present the card between runs. `-f <dev>` instead selects a **libnfc
     PN53x/PN5180 raw-frame backend** (`LibnfcIClass`): selectICLASS then loclass command frames
     over `pynfc.iclass_transceive`, with CSN-diversified default-key auth (READCHECK→MAC→CHECK) —
     the card crypto done on the host with our own `loclass` keys, no reader key slot. HW-verified
     on a PN532 (`-f pn532_uart:/dev/ttyUSB0`): full dump + DECRYPT match the OMNIKEY. Needs a
     reader that can modulate iCLASS — a working PN532 (the SCL3711/PN533 and some clones can't;
     set the module's interface DIP switch to UART/HSU) or the PN5180.

### Support modules in `rfidiot/`
- `iso15693.py` — ISO/IEC 15693 (vicinity cards) + NXP ICODE protocol layer:
  request-flag handling, CRC-16/X-25, frame builders for the whole 15693 command set
  and the ICODE customs, response parsers, an `ISO15693` driver class, and an offline
  `selftest()`. Reader-agnostic (drives an `rfidiot.card` via `card.iso15693_transceive()`,
  like `pace.py`). Exposed by `rfidiot-cli.py`'s `ISO15693`/`ICODE` command group.
- `pyproxmark.py` — Proxmark3 (Iceman) back-end (`READER_PROXMARK`): drives the `pm3`
  client's `hf 15 raw` as a raw ISO 15693 transceiver (RFIDIOt builds the frames). First
  15693 transceive backend, hw-verified on an RDV4 (INVENTORY/INFO/READ/WRITE/SECURITY/
  SIGNATURE); the `hf 15 raw` output parser is the piece most likely to need a tweak on a
  different Iceman build (see `TODO.md` §24). Wires up **only** the Proxmark's 15693/ICODE
  path — the device does far more (LF, 14443, MIFARE, iCLASS, Hitag, …); those are future
  work. libnfc/PN53x and PC/SC native 15693 are not wired (no native 15693 on PN532/533;
  the OMNIKEY driver exposes no transparent exchange).
- `iclass_omnikey.py` — the OMNIKEY iCLASS transport used by `iclass.py`: the `0x42000C21`
  escape (standard CLA 80) and the secured CLA-84 session (3DES-EDE2-CBC + single-DES-CBC-MAC,
  public-domain KCUR reader session keys), ported from the holiman/loclass + ColdHeat
  (`iclassified.c`) lineage. Uses pyscard directly (not `READER_*`); see TODO §20 for folding
  it into the reader abstraction.
- `loclass.py` — iCLASS/Picopass crypto + raw command-frame builders (the iClass cipher, MAC,
  CRC16, standard + elite key diversification), ported from pm3's loclass and self-test-validated
  offline (`python3 -m rfidiot.loclass`). Reader-agnostic; feeds both `iclass_omnikey.py` and a
  future raw-frame PN53x/PN5180 iCLASS path. `load_keys()` reads `iclass_default_keys.dic` (the
  genuinely-public default Kd/Kc auth keys, mirrored from pm3). The leaked HID 3DES *decryption*
  key is NOT bundled — it stays machine-local in `~/.rfidiot/iclass_decryptionkey.bin` (user-supplied;
  `.gitignore`-guarded), and `iclass.py DECRYPT` also takes it via `-k` / `$RFIDIOT_ICLASS_DECRYPTKEY`.
- `pace.py` — PACE (ICAO 9303 Part 11) access protocol: ECDH with Generic Mapping,
  3DES-CBC/AES secure messaging. Reader-agnostic (drives an `rfidiot.card`); uses
  pycryptodome's `ECC` for the curve maths. `mrpkey.py` calls it on the `PACE` keyword.
- `pynfc.py` — ctypes wrapper around the native **libnfc** shared library
  (`READER_LIBNFC`); libnfc enums/structs, aligned to libnfc 1.8. `sendAPDU()` is the
  raw transceive used for everything over libnfc.
- `pyandroid.py` — Android NFC device over a socket (`READER_ANDROID`).
- `pychameleon.py` — Chameleon Ultra over USB CDC serial (`READER_CHAMELEON`).
- `pytwn4.py` — ELATEC TWN4 over its Simple Protocol (USB CDC / serial,
  `READER_TWN4`): ISO 14443-A/B select, own RATS (FSD 128) and software T=CL
  over raw `ISO14443_3_TDX` frames (shares `pynfc._tcl_exchange`).
- `pn532.py` — PN532 chipset constants/helpers.
- `iso3166.py` — country-code tables for the ePassport tools.
- `rfidiotglobals.py` — the global `Debug` flag shared across modules.

## Configuration

Reader defaults live in `rfidiot/__init__.py`. Override precedence: command-line
options > `$RFIDIOtconfig_opts` (path to an options file) > `./RFIDIOtconfig.opts` >
`/etc/RFIDIOtconfig.opts` > `$RFIDIOtconfig` (inline options string). The `.opts`
file holds a single line of options exactly as on the command line.

## Dependencies

Python 3 with `pycryptodome` (`Crypto.Cipher.DES/DES3`, `Crypto.Hash.SHA` — ePassport
BAC and EMV offline crypto) and `pyscard` (PC/SC; needs `pcscd`). `passiveauth.py`
does all its X.509/CMS/CSCA handling by shelling out to `openssl` (no Python crypto
library), which also makes it tolerant of real-world passport cert encoding quirks.
`pyserial` is imported lazily for serial
readers (ACG/Frosch/DemoTag). libnfc (shared library) is required for `READER_LIBNFC`.
Missing pyscard/pcscd only warns at import time.

## Conventions when editing

- **Data is passed around as hex strings** (uppercase on the PCSC/libnfc paths), and
  helpers on the `rfidiot` class do conversions: `ToHex`/`ToBinary` (bytes↔hex;
  `ToBinary` returns a **bytearray**), `ListToHex`, `ReadablePrint` (bytes/bytearray→
  printable ASCII), `ToBinaryString`. Mind the Py3 bytes/str/bytearray distinction:
  `data[i]` on bytes is an `int`, iterating bytes yields `int`s, `/` is float division
  (use `//` for indices/lengths), and `.decode/.encode("hex")` do not exist (use the
  helpers). See `docs/python3-typing-audit.md` for the recurring Py2→Py3 pitfalls.
- Reader-specific behavior belongs in `RFIDIOt.py` behind a `READER_*` branch, not in
  client scripts. Per `rfidiot-cli.py`'s header, scripts are deliberately written
  "longhand" for clarity so individual functions can be extracted.
- Hardware tooling: the primary dev reader is a libnfc PN53x (SCL3711). `linux/`
  holds a udev rule and a modprobe blacklist so libnfc can claim such readers
  non-root (the in-kernel `pn533_usb` driver otherwise grabs them).
- `TODO.md` tracks remaining work (DESFire script import, the typing sweep in the
  untested serial/socket tools, hardware-verification tasks).
