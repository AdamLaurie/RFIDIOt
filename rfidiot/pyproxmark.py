#  pyproxmark.py - Proxmark3 client transport for RFIDIOt
# -*- coding: utf-8 -*-
#
#  Copyright 2026 Adam Laurie <adam@algroup.co.uk>
#
#  This program is free software; you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation; either version 2 of the License, or
#  (at your option) any later version.
#
"""
Proxmark3 reader back-end (READER_PROXMARK).

The Proxmark3 (Iceman firmware) has full native ISO 15693 / NXP ICODE support
and, crucially, can put an **arbitrary raw 15693 frame** on the air with
``hf 15 raw``. RFIDIOt drives it purely as a raw transceiver: RFIDIOt builds the
frames (rfidiot/iso15693.py) and the Proxmark just carries the bytes. This keeps
all protocol logic in RFIDIOt and lets the same command layer run on any reader
that can transceive.

The Proxmark3 is of course a full LF+HF platform (125 kHz LF, ISO 14443-A/B,
MIFARE, iCLASS, Hitag, sniffing, standalone modes, ...). This back-end wires up
only its native ISO 15693 / NXP ICODE path for now; the other protocols are
future work.

Transport: this wrapper shells out to the Proxmark **client** (the ``pm3`` helper
or the ``proxmark3`` binary). It does NOT speak the Proxmark USB protocol itself,
so it tracks the client rather than the firmware wire format - far more robust
across firmware revisions (the user flashes "latest" before testing).

*** HARDWARE-VERIFIED on a Proxmark3 RDV4 (Iceman) ***
INVENTORY / INFO / READ / WRITE / SECURITY / SIGNATURE were exercised against real
ICODE SLIX2 tags. The one caveat: the ``hf 15 raw`` output format has changed
between Iceman releases, so the response parser (_parse_raw_response) is the piece
most likely to need a tweak against a different client build. Run any tool with -d
(debug) to dump the raw client output, which is exactly what _parse_raw_response
is fed.
"""

import os
import re
import shutil
import subprocess


class ProxmarkError(Exception):
    pass


class Proxmark:
    readername = "Proxmark3"

    def __init__(self, port=None, client=None, debug=False, timeout=20):
        """port   : serial device (e.g. /dev/ttyACM0); None -> let `pm3` auto-detect.
        client : path to the client binary; None -> find `pm3` then `proxmark3`.
        """
        self.debug = debug
        self.timeout = timeout
        self.port = port
        self.client = client or self._find_client()
        if self.client is None:
            raise ProxmarkError(
                "no Proxmark client found on PATH (looked for 'pm3' and "
                "'proxmark3'); pass the path with -l <path> or set it in config")
        # `pm3` is the wrapper that auto-detects the port; the bare `proxmark3`
        # binary needs one. Remember which we have so _run() builds the right
        # argument list.
        self._is_pm3_wrapper = os.path.basename(self.client).startswith("pm3")
        self.version = self._probe()

    # -- client discovery / invocation --------------------------------------
    @staticmethod
    def _find_client():
        for name in ("pm3", "proxmark3"):
            path = shutil.which(name)
            if path:
                return path
        return None

    def _run(self, commands):
        """Run one or more client commands in a single client session (so the RF
        field and card state persist across them - needed for the SLIX2/DNA
        password handshakes). `commands` is a list of client command strings.
        Returns the client's combined stdout/stderr text."""
        script = ";".join(commands)
        if self._is_pm3_wrapper:
            # The `pm3` wrapper auto-detects the port and passes it to proxmark3
            # itself; giving it one too makes proxmark3 see two ports and abort.
            # So always let the wrapper auto-detect (-l selects a port only for the
            # bare `proxmark3` client, below).
            argv = [self.client, "-c", script]
        else:
            # proxmark3 -p <port> -c "cmd;cmd"
            if not self.port:
                raise ProxmarkError(
                    "the 'proxmark3' binary needs a port - pass -l /dev/ttyACM0")
            argv = [self.client, "-p", self.port, "-c", script]
        if self.debug:
            print("  pm3 $ %s" % " ".join(argv))
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise ProxmarkError("Proxmark client timed out after %ds" % self.timeout)
        except OSError as e:
            raise ProxmarkError("could not run Proxmark client: %s" % e)
        out = (proc.stdout or "") + (proc.stderr or "")
        if self.debug:
            print(out)
        return out

    def _probe(self):
        "Return a one-line client/firmware version string, or a placeholder."
        try:
            out = self._run(["hw version"])
        except ProxmarkError as e:
            raise ProxmarkError("Proxmark not responding: %s" % e)
        # The client prints its version as a line like "  Iceman/master/v4.xxxx ...";
        # match that token specifically (a bare "proxmark3" also appears in the
        # session-log path, and "Iceman" alone in other banners).
        for line in out.splitlines():
            s = line.strip()
            if "Iceman/" in s and "/v" in s:
                return s
        for line in out.splitlines():           # non-Iceman / custom builds
            s = line.strip()
            if re.search(r"\bv\d+\.\d+", s) and "log" not in s.lower():
                return s
        return "Proxmark3 (version unknown)"

    # -- ISO 15693 raw transceive -------------------------------------------
    def transceive15693(self, frame_hex, crc=True, keepfield=False):
        """Put one raw ISO 15693 frame on the air and return the card response as
        an uppercase hex string (CRC already stripped), or None if the card was
        silent. `frame_hex` is the request WITHOUT CRC; crc=True has the Proxmark
        append and verify it. keepfield leaves the field energised afterwards."""
        frame_hex = "".join(frame_hex.split()).upper()
        # -a activates the field (each one-shot client call starts with it off);
        # -w waits longer for the response (needed for writes, harmless for reads);
        # -c appends+checks the CRC; -k keeps the field on afterwards.
        opts = ["hf", "15", "raw", "-a", "-w"]
        if crc:
            opts.append("-c")
        if keepfield:
            opts.append("-k")
        opts += ["-d", frame_hex]
        out = self._run([" ".join(opts)])
        return self._parse_raw_response(out, crc=crc)

    @staticmethod
    def _parse_raw_response(output, crc=True):
        """Pull the card response bytes out of `hf 15 raw` client output.

        The Iceman RDV4 client prints the response on a success line as
            [+] ( 17 ) 00 0F 35 20 A0 ... 12 82
        i.e. a '( N )' received-length marker (N decimal) followed by the bytes,
        the last two of which are the card's CRC. We take the last [+] line that
        carries a byte payload, dropping the '( N )' count (whose value would
        otherwise be mistaken for a data byte). A few older multi-line formats
        ('received N bytes:' then a hex line) are handled as a fallback. Returns
        the response hex with the trailing CRC stripped when crc=True; None if no
        response line is present (silent card / error)."""
        lines = output.splitlines()

        def payload_tokens(line):
            # keep only genuine success lines; skip the command echo
            if "-->" in line or not re.match(r"\s*\[\+\]", line):
                return []
            s = re.sub(r"^\s*\[\+\]", "", line)
            # drop a leading '( N )' received-length marker if present
            m = re.match(r"\s*\(\s*\d+\s*\)\s*(.*)$", s)
            if m:
                s = m.group(1)
            elif re.search(r"received|response|\bresp\b", s, re.I):
                s = ""   # header line; the hex is on the next [+] line
            return re.findall(r"\b[0-9a-fA-F]{2}\b", s)

        candidate = None
        for line in lines:
            toks = payload_tokens(line)
            if len(toks) >= 2:
                candidate = toks      # last payload line wins
        if not candidate:
            return None
        resp = "".join(t.upper() for t in candidate)
        if crc and len(resp) >= 6:     # strip the 2 CRC bytes the card appended
            resp = resp[:-4]
        return resp

    # -- convenience: high-level inventory via the client -------------------
    def identify15693(self):
        """Use the client's own `hf 15 info` to read UID + system info, as a
        cross-check on the raw path. Returns the raw client text."""
        return self._run(["hf 15 info"])

    def deconfigure(self):
        pass
