"""Collect the reviewed endpoint probe over the existing VM serial channel."""
import argparse
import base64
import json
import os
import re
import time
from pathlib import Path

import libvirt

KEY_ROWS = (
    ("1234567890", "!@#$%^&*()", range(2, 12)),
    ("qwertyuiop", "QWERTYUIOP", range(16, 26)),
    ("asdfghjkl", "ASDFGHJKL", range(30, 39)),
    ("zxcvbnm", "ZXCVBNM", range(44, 51)),
    ("-=[];'`\\,./", '_+{}:"~|<>?', (12, 13, 26, 27, 39, 40, 41, 43, 51, 52, 53)),
)
PROBE = (
    "$p=([IO.DriveInfo]::GetDrives()|?{$_.IsReady-and$_.VolumeLabel-eq'ADIEPROBE'}).Name;"
    "&([scriptblock]::Create([IO.File]::ReadAllText($p+'read.ps1')))"
)
FRAME = re.compile(rb"ADIE1:(\d{1,4}):(\d{1,4}):([A-Za-z0-9+/=]{1,240})")


def receive(stream, timeout=55):
    pending = b""
    frames = {}
    expected = None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = stream.recv(65536)
        if chunk == b"":
            raise RuntimeError("VM serial stream closed before the capture completed")
        if chunk != -2:
            lines = (pending + chunk).split(b"\n")
            pending = lines.pop()[-512:]
            for line in lines:
                frame = FRAME.search(line)
                if not frame:
                    continue
                index, total = int(frame[1]), int(frame[2])
                if not 0 <= index < total <= 1024 or (expected is not None and expected != total) or index in frames:
                    raise RuntimeError("Unexpected endpoint evidence frame")
                expected = total
                frames[index] = frame[3]
                if len(frames) == total:
                    payload = b"".join(frames[index] for index in range(total))
                    return json.loads(base64.b64decode(payload, validate=True))
        time.sleep(0.05)
    raise TimeoutError(f"VM serial capture received {len(frames)} of {expected or 'unknown'} frames")


def enter_probe(domain):
    keys = {" ": [57]}
    for plain, shifted, codes in KEY_ROWS:
        for low, high, code in zip(plain, shifted, codes):
            keys[low], keys[high] = [code], [42, code]

    def send(codes):
        domain.sendKey(libvirt.VIR_KEYCODE_SET_LINUX, 55, codes, len(codes))
        time.sleep(0.10)

    send([1])
    send([29, 46])
    time.sleep(0.5)
    for char in PROBE:
        send(keys[char])
    time.sleep(0.5)
    send([28])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("guest")
    parser.add_argument("output", type=Path, nargs="?", help="Capture serial evidence when an output path is supplied")
    args = parser.parse_args()
    os.umask(0o077)
    connection = libvirt.open("qemu:///system")
    stream = None
    try:
        domain = connection.lookupByName(args.guest)
        if args.output:
            stream = connection.newStream(libvirt.VIR_STREAM_NONBLOCK)
            domain.openConsole(None, stream, libvirt.VIR_DOMAIN_CONSOLE_SAFE)
        enter_probe(domain)
        if stream:
            result = receive(stream)
            args.output.write_text(json.dumps(result))
            platform = result["sections"]["platform"]["values"]
            print({key: platform.get(key) for key in ("caption", "edition", "build", "domain_joined")})
    finally:
        if stream:
            stream.abort()
        connection.close()


if __name__ == "__main__":
    main()
