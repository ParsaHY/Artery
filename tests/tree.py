"""Exercise authenticated directory transfers over isolated loopback."""

import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from loopback import BATCH_LOOPBACK, batch_receiver, enroll, expect_exit, identity, peer, run, sha256


def transfer(binary, destination, sender, receiver, source, *flags, answer=b"yes\n", expected=0):
    with batch_receiver(binary, destination, receiver, *flags) as (incoming, port):
        command = [binary, "send-tree", BATCH_LOOPBACK, str(port), *sender, source]
        with subprocess.Popen(command, stderr=subprocess.PIPE) as outgoing:
            _, receive_log = incoming.communicate(answer, timeout=30)
            _, send_log = outgoing.communicate(timeout=30)
        assert incoming.returncode == outgoing.returncode == expected, (receive_log, send_log)
        return receive_log


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="artery-tree-") as scratch:
        root = Path(scratch)
        sender = (*identity(root, "sender"), root / "receiver-pin.pem")
        receiver = (*identity(root, "receiver"), root / "sender-pin.pem")
        enroll(binary, receiver[0], sender[2])
        enroll(binary, sender[0], receiver[2])
        source = root / "source"
        (source / "nested" / "empty").mkdir(parents=True)
        payload = source / "nested" / "café.bin"
        payload.write_bytes(bytes(range(256)) * 1053)
        timestamp = 1_699_999_999_123_456_789
        before_epoch = -123_456_789
        empty_dir = source / "nested" / "empty"
        for path in (source, source / "nested", payload):
            os.utime(path, ns=(timestamp, timestamp))
        os.utime(empty_dir, ns=(before_epoch, before_epoch))
        destination = root / "receive"
        destination.mkdir()

        transfer(binary, destination, sender, receiver, source, answer=b"no\n", expected=1)
        assert not list(destination.iterdir())
        for name in ("source", "source.1"):
            transfer(binary, destination, sender, receiver, source)
            saved = destination / name
            assert sha256(saved / "nested" / payload.name) == sha256(payload)
            for path in (saved, saved / "nested", saved / "nested" / "empty", saved / "nested" / payload.name):
                expected = before_epoch if path.name == "empty" else timestamp
                assert path.stat().st_mtime_ns == expected, path
        log = transfer(binary, destination, sender, receiver, source, "--skip")
        assert b"0 completed, 4 skipped" in log, log

        def entry(name, parent=0, kind=0):
            return struct.pack(">HBQQH", parent, kind, 0, timestamp, len(name)) + name

        malformed = (
            (entry(b".."),),
            (entry(b"child", parent=1),),
            (entry(b"file"), entry(b"child", parent=1)),
            (entry(b"duplicate"), entry(b"duplicate")),
            (entry(b"unknown", kind=2),),
        )
        for entries in malformed:
            with batch_receiver(binary, destination, receiver) as (incoming, port):
                with peer(port, receiver[0], sender[:2], BATCH_LOOPBACK) as connection:
                    connection.sendall(b"ART\x04" + struct.pack(">H", len(entries)) + b"".join(entries))
                    log = expect_exit(incoming, b"Invalid transfer")
                    assert b"Authenticated offer" not in log
        assert {path.name for path in destination.iterdir()} == {"source", "source.1"}

        (source / "link").symlink_to(payload)
        error = run(binary, "send-tree", BATCH_LOOPBACK, "1", *sender, source, success=False)
        assert b"ordinary file or a supported directory" in error
    print("Directory hierarchy, empty directories, timestamps, authorization, collisions and symlink rejection passed")


if __name__ == "__main__":
    main()
