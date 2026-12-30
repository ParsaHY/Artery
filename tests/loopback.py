"""Run with python3 tests/loopback.py build/artery [--large]."""

import argparse
import contextlib
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import tempfile
import time

LOOPBACK = "127.0.0.1"
READY = b"Waiting for one authorized loopback transfer.\n"
ACCEPTED = b"\x01"
COMPLETE = b"\x02"
FINISHED = b"\x03"


def offer(length):
    return struct.pack(">3sBQ", b"ART", 1, length)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def free_port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def receiver(binary, destination, measure=False):
    port = free_port()
    rss = destination.parent / "receiver.rss"
    prefix = ["/usr/bin/time", "-f", "%M", "-o", rss] if measure else []
    command = [*prefix, binary, "receive", LOOPBACK, str(port), destination, "--accept"]
    with subprocess.Popen(command, stderr=subprocess.PIPE) as process:
        try:
            assert select.select([process.stderr], [], [], 5)[0], "Receiver readiness timed out"
            assert process.stderr.readline() == READY
            yield process, port
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def expect_exit(process, message, status=1, timeout=20):
    _, stderr = process.communicate(timeout=timeout)
    assert process.returncode == status and message in stderr, stderr


def clean(directory, destination):
    assert not destination.exists()
    assert not list(directory.iterdir()), list(directory.iterdir())


def transfer(binary, root, name, length):
    src = root / name
    folder = root / f"{name}-output"
    folder.mkdir()
    destination = folder / "result"

    # Sparse source with nonzero markers at both ends of the large-file boundary.
    with src.open("wb") as stream:
        stream.truncate(length)
        if length:
            for offset in {0, min(length - 1, (1 << 32) - 1), length - 1}:
                stream.seek(offset)
                stream.write(b"\xa5")

    with receiver(binary, destination, measure=True) as (process, port):
        sender_rss = folder / "sender.rss"
        command = [
            "/usr/bin/time", "-f", "%M", "-o", sender_rss,
            binary, "send", LOOPBACK, str(port), src,
        ]
        sender = subprocess.run(command, timeout=120, capture_output=True)
        assert sender.returncode == 0, sender.stderr
        expect_exit(process, b"Transfer complete", status=0, timeout=120)
    source_hash = sha256(src)
    assert destination.stat().st_size == length
    assert sha256(destination) == source_hash
    assert destination.stat().st_mode & 0o777 == 0o600
    received_rss = folder / "receiver.rss"
    assert set(folder.iterdir()) == {destination, sender_rss, received_rss}
    print(
        f"{name}: {length} bytes, SHA-256 {source_hash}, "
        f"peak RSS send/receive {sender_rss.read_text().strip()}/"
        f"{received_rss.read_text().strip()} KiB",
        flush=True,
    )


def receiver_cases(binary, root):
    folder = root / "receiver-cases"
    folder.mkdir()
    destination = folder / "result"
    payload = b"fragmented payload"

    with receiver(binary, destination) as (process, port):
        with socket.create_connection((LOOPBACK, port), timeout=15) as peer:
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for octet in offer(len(payload)):
                peer.sendall(bytes([octet]))
                time.sleep(0.01)
            assert peer.recv(1) == ACCEPTED
            for octet in payload:
                peer.sendall(bytes([octet]))
                time.sleep(0.01)
            peer.sendall(FINISHED)
            peer.shutdown(socket.SHUT_WR)
            assert peer.recv(1) == COMPLETE
        expect_exit(process, b"Transfer complete", status=0)
    assert destination.read_bytes() == payload
    destination.unlink()

    for header in (b"BAD\x01" + offer(0)[4:], b"ART\x02" + offer(0)[4:], offer(1 << 63)):
        with receiver(binary, destination) as (process, port):
            with socket.create_connection((LOOPBACK, port), timeout=15) as peer:
                peer.sendall(header)
            expect_exit(process, b"Invalid transfer")
        clean(folder, destination)

    failures = [
        (3, b"x", b"disconnected"),
        (1, b"x", b"disconnected"),
        (1, b"x" + FINISHED + b"x", b"more bytes"),
    ]
    for length, data, message in failures:
        with receiver(binary, destination) as (process, port):
            with socket.create_connection((LOOPBACK, port), timeout=15) as peer:
                peer.sendall(offer(length))
                assert peer.recv(1) == ACCEPTED
                peer.sendall(data)
                peer.shutdown(socket.SHUT_WR)
                expect_exit(process, message)
        clean(folder, destination)

    for action, message in (("cancel", b"cancelled"), ("idle", b"Timed out")):
        with receiver(binary, destination) as (process, port):
            with socket.create_connection((LOOPBACK, port), timeout=15) as peer:
                peer.sendall(offer(3))
                assert peer.recv(1) == ACCEPTED
                peer.sendall(b"x")
                if action == "cancel":
                    process.send_signal(signal.SIGINT)
                expect_exit(process, message)
        clean(folder, destination)

    # Create a dangling symlink after authorization, when the staging file already exists.
    sentinel = folder / "must-not-create"
    with receiver(binary, destination) as (process, port):
        with socket.create_connection((LOOPBACK, port), timeout=15) as peer:
            peer.sendall(offer(1))
            assert peer.recv(1) == ACCEPTED
            destination.symlink_to(sentinel)
            peer.sendall(b"x" + FINISHED)
            peer.shutdown(socket.SHUT_WR)
            expect_exit(process, b"already exists")
    assert destination.readlink() == sentinel
    assert set(folder.iterdir()) == {destination}
    destination.unlink()
    print("Receiver: fragmented offer and payload, invalid offers, disconnects, extra bytes, cancellation, timeout and no-overwrite race passed")


def sender_cases(binary, root):
    source = root / "sender-source"
    source.write_bytes(bytes(range(256)) * 32768)
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        server.bind((LOOPBACK, 0))
        server.listen(1)
        server.settimeout(15)
        port = str(server.getsockname()[1])
        with subprocess.Popen(
            [binary, "send", LOOPBACK, port, source], stderr=subprocess.PIPE
        ) as process:
            with server.accept()[0] as peer:
                peer.settimeout(15)
                stream = peer.makefile("rb")
                length = source.stat().st_size
                with stream:
                    assert stream.read(12) == offer(length)
                    # No payload may arrive before explicit receiver acceptance.
                    peer.settimeout(0.1)
                    try:
                        received = peer.recv(1)
                        raise AssertionError(f"Sender produced {received!r} before acceptance")
                    except TimeoutError:
                        pass
                    peer.settimeout(15)
                    peer.sendall(ACCEPTED)
                    time.sleep(0.2)
                    digest = hashlib.sha256()
                    remaining = length
                    while remaining:
                        data = stream.read(min(32768, remaining))
                        assert data
                        digest.update(data)
                        remaining -= len(data)
                    assert digest.hexdigest() == sha256(source)
                    assert stream.read(2) == FINISHED
                    peer.sendall(COMPLETE)
            expect_exit(process, b"Transfer complete", status=0)

    link = root / "source-link"
    link.symlink_to(source)
    fifo = root / "source-fifo"
    os.mkfifo(fifo)
    for invalid in (link, fifo, root):
        result = subprocess.run(
            [binary, "send", LOOPBACK, port, invalid], capture_output=True, timeout=5
        )
        assert result.returncode == 1 and b"ordinary file" in result.stderr, result.stderr
    print("Sender: approval gating, payload under backpressure, and rejection of symlink, FIFO and directory passed")


def invalid_cli(binary, root):
    destination = root / "unauthorized"
    examples = [
        (["receive", LOOPBACK, "55321", destination], b"--accept"),
        (["receive", "0.0.0.0", "55321", destination, "--accept"], b"loopback address"),
        (["send", "::1", "55321", destination], b"loopback address"),
        (["send", LOOPBACK, "65536", destination], b"port"),
    ]
    for args, message in examples:
        outcome = subprocess.run([binary, *args], capture_output=True, timeout=5)
        assert outcome.returncode == 1 and message in outcome.stderr, outcome.stderr
    assert not destination.exists()
    print("CLI: missing authorization, non-loopback address, unsupported address family and invalid port rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--large", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="artery-loopback-") as isolated:
        root = Path(isolated)
        invalid_cli(binary, root)
        transfer(binary, root, "empty", 0)
        transfer(binary, root, "small", 1048593)
        receiver_cases(binary, root)
        sender_cases(binary, root)
        if args.large:
            transfer(binary, root, "large", (1 << 32) + 65537)


if __name__ == "__main__":
    main()
