"""Run with python3 tests/loopback.py build/artery [--large]."""

import argparse
import contextlib
import hashlib
import os
import resource
import select
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
from pathlib import Path

LOOPBACK = "127.0.0.1"
BATCH_LOOPBACK = "127.0.0.2"
READY = b"Waiting for one authorized loopback transfer.\n"


def run(binary, *args, success=True):
    result = subprocess.run([binary, *args], capture_output=True, timeout=180)
    assert (result.returncode == 0) == success, result.stderr
    return result.stderr


def identity(root, name, expired=False):
    cert, key = root / f"{name}.pem", root / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-newkey", "ed25519", "-nodes", "-x509", "-subj",
         f"/CN={name}", "-addext", "basicConstraints=critical,CA:FALSE", "-days",
         "1", "-out", cert, "-keyout", key],
        capture_output=True, check=True,
    )
    if expired:
        subprocess.run(
            ["openssl", "x509", "-in", cert, "-signkey", key, "-days", "-1", "-out", cert],
            capture_output=True, check=True,
        )
    return cert, key


def enroll(binary, cert, record, success=True):
    return run(binary, "enroll", cert, hashlib.sha256(cert.read_bytes()).hexdigest(),
               record, success=success)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def short_file_limit():
    resource.setrlimit(resource.RLIMIT_FSIZE, (4, 4))
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)


def expect_exit(process, message, status=1, timeout=180):
    _, stderr = process.communicate(timeout=timeout)
    assert process.returncode == status and message in stderr, stderr
    return stderr


@contextlib.contextmanager
def receiver(binary, destination, credentials, *options, limit=False, ready=True):
    with socket.socket() as reserve:
        reserve.bind((LOOPBACK, 0))
        port = reserve.getsockname()[1]
    command = [binary, "receive", LOOPBACK, str(port), destination,
               *credentials, "--accept", *options]
    with subprocess.Popen(command, stderr=subprocess.PIPE,
                          preexec_fn=short_file_limit if limit else None) as process:
        try:
            assert select.select([process.stderr], [], [], 5)[0], "Readiness timed out"
            if ready:
                assert process.stderr.readline() == READY
            yield process, port
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def offer(length):
    return struct.pack(">3sBQ", b"ART", 2, length)


def client_context(server_cert, credentials):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(server_cert))
    if credentials:
        ctx.load_cert_chain(*credentials)
    return ctx


@contextlib.contextmanager
def peer(port, server_cert, credentials, address=LOOPBACK):
    ctx = client_context(server_cert, credentials)
    with socket.create_connection((address, port), timeout=4) as raw:
        with ctx.wrap_socket(raw) as conn:
            assert conn.version() == "TLSv1.3"
            yield conn


def rejected_handshake(port, server_cert, credentials):
    try:
        with peer(port, server_cert, credentials) as conn:
            conn.sendall(offer(0))
            assert conn.recv(1) == b"", "Unauthenticated peer received a response"
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
        pass


def corrupted_record(port, server_cert, credentials):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    conn = client_context(server_cert, credentials).wrap_bio(incoming, outgoing)
    with socket.create_connection((LOOPBACK, port), timeout=4) as raw:
        while True:
            try:
                conn.do_handshake()
                raw.sendall(outgoing.read())
                break
            except ssl.SSLWantReadError:
                raw.sendall(outgoing.read())
                encrypted = raw.recv(65536)
                assert encrypted
                incoming.write(encrypted)
        conn.write(offer(0))
        record = bytearray(outgoing.read())
        record[-1] ^= 1
        raw.sendall(record)
        try:
            raw.recv(4096)
        except ConnectionResetError:
            pass


def test_transfers(binary, root, alice, bob, large):
    source = root / "source"
    destination = root / "output" / "file"
    destination.parent.mkdir()
    for size, sender, listener in ((0, alice, bob), (1048593, bob, alice),
                                   (4295032833 if large else 262145, alice, bob)):
        with source.open("wb") as stream:
            stream.truncate(size)
            if size:
                stream.seek(size - 1)
                stream.write(b"x")
        with receiver(binary, destination, listener) as (process, port):
            sender_output = run(binary, "send", LOOPBACK, str(port), source, *sender)
            receiver_output = expect_exit(process, b"Transfer complete", status=0)
        for output in (sender_output, receiver_output):
            initial_percent = 0 if size else 100
            initial = f"Transferring: 0/{size} bytes ({initial_percent}%), speed and ETA unknown".encode()
            verifying = f"Verifying: {size}/{size} bytes (100%)".encode()
            completed = f"Transfer complete: {size} bytes.".encode()
            assert output.index(initial) < output.index(verifying) < output.index(completed), output
        assert destination.stat().st_size == size
        assert destination.stat().st_mode & 0o777 == 0o600
        assert sha256(destination) == sha256(source)
        destination.unlink()
        print(f"Authenticated transfer: {size} bytes, independent digest matched", flush=True)
    source.write_bytes(b"replacement")
    destination.write_bytes(b"original")
    for flags in ((), ("--skip",), ("--overwrite",)):
        with receiver(binary, destination, bob, *flags) as (process, port):
            run(binary, "send", LOOPBACK, str(port), source, *alice, success=flags != ("--skip",))
            if flags == ("--skip",):
                expect_exit(process, b"skipped")
            else:
                expect_exit(process, b"Transfer complete", status=0)
        if flags != ("--overwrite",):
            assert destination.read_bytes() == b"original"
            assert destination.with_name("file.1").read_bytes() == b"replacement"
        else:
            assert destination.read_bytes() == b"replacement"
    print("Collision policies passed", flush=True)


def test_rejections(binary, root, alice, bob, stranger, expired):
    out = root / "rejections"
    out.mkdir()
    target = out / "target"
    for credentials in (None, stranger, expired):
        listener = bob
        if credentials == expired:
            listener = (*bob[:2], expired[0])  # Exercise expiry independently of identity mismatch.
        with receiver(binary, target, listener) as (process, port):
            rejected_handshake(port, bob[0], credentials)
            expect_exit(process, b"TLS authentication")
        assert not list(out.iterdir())

    with receiver(binary, target, bob) as (process, port):
        with socket.create_connection((LOOPBACK, port), timeout=4) as conn:
            conn.sendall(b"\x16\x03\x01")
        expect_exit(process, b"TLS authentication")

    with receiver(binary, target, bob) as (process, port):
        corrupted_record(port, bob[0], alice[:2])
        expect_exit(process, b"TLS authentication")
    assert not list(out.iterdir())
    with receiver(binary, target, bob) as (process, port):
        with socket.create_connection((LOOPBACK, port), timeout=4):
            expect_exit(process, b"Timed out", timeout=15)
    with receiver(binary, target, (*bob[:2], bob[0])) as (process, port):
        rejected_handshake(port, bob[0], alice[:2])
        expect_exit(process, b"TLS authentication")
    source = root / "source"
    with receiver(binary, target, bob) as (process, port):
        assert b"TLS authentication" in run(
            binary, "send", LOOPBACK, str(port), source, alice[0], stranger[1], bob[0], success=False,
        )
        expect_exit(process, b"TLS authentication")
    assert not list(out.iterdir())
    print("Missing, incorrect, expired peer, handshake interruption and timeout, "
          "untrusted client, mismatched local key and tampered record rejected", flush=True)

    for frame in (b"BAD" + offer(0)[3:], offer(1 << 63)):
        with receiver(binary, target, bob) as (process, port):
            with peer(port, bob[0], alice[:2]) as conn:
                for byte in frame:
                    conn.sendall(bytes([byte]))
                expect_exit(process, b"Invalid transfer")
        assert not list(out.iterdir())

    command = [binary, "receive", LOOPBACK, "47691", target, *bob]
    assert b"explicitly authorize" in run(*command, success=False)
    for path in (out / ".." / "target", target):
        if path == target:
            target.symlink_to(root / "escape")
        with receiver(binary, path, bob, ready=False) as (process, _):
            expect_exit(process, b"Destination must be an ordinary file")
    target.unlink()
    alias = root / "alias"
    alias.symlink_to(out, target_is_directory=True)
    with receiver(binary, alias / "target", bob, ready=False) as (process, _):
        expect_exit(process, b"Destination must be an ordinary file")
    assert not (root / "escape").exists()

    for mode in ("digest", "extra", "disconnect", "cancel", "storage"):
        with receiver(binary, target, bob, limit=mode == "storage") as (process, port):
            with peer(port, bob[0], alice[:2]) as conn:
                payload = b"test payload"
                conn.sendall(offer(len(payload)))
                assert conn.recv(1) == b"\x01"
                if mode == "cancel":
                    conn.sendall(payload[:2])
                    process.send_signal(signal.SIGINT)
                elif mode == "disconnect":
                    conn.sendall(payload[:2])
                else:
                    digest = hashlib.sha256(payload).digest()
                    if mode == "digest":
                        digest = bytes(32)
                    conn.sendall(payload + b"\x03" + digest + (b"extra" if mode == "extra" else b""))
            expected = {
                "digest": b"SHA-256", "extra": b"more bytes", "disconnect": b"TLS authentication",
                "cancel": b"cancelled", "storage": b"size limit",
            }
            expect_exit(process, expected[mode])
        assert not list(out.iterdir()), list(out.iterdir())
    with receiver(binary, target, bob) as (process, port):
        with peer(port, bob[0], alice[:2]) as conn:
            conn.sendall(offer(1))
            assert conn.recv(1) == b"\x01"
            target.symlink_to(root / "escape")
            conn.sendall(b"x\x03" + hashlib.sha256(b"x").digest())
            try:
                conn.unwrap()
            except (ssl.SSLError, ConnectionResetError):
                pass
        expect_exit(process, b"Destination must be an ordinary file")
    assert target.is_symlink() and not (root / "escape").exists()
    target.unlink()
    assert not list(out.iterdir())

    with receiver(binary, target, bob) as (process, port):
        with peer(port, bob[0], alice[:2]) as conn:
            conn.sendall(offer(16))
            assert conn.recv(1) == b"\x01"
            conn.sendall(b"partial")
            process.kill()
            process.wait(timeout=5)
    assert not target.exists()
    staging = list(out.iterdir())
    assert len(staging) == 1 and staging[0].stat().st_mode & 0o777 == 0o600
    print("Malformed and oversized offers, authorization, paths, integrity, cleanup "
          "and crash isolation passed", flush=True)


@contextlib.contextmanager
def batch_receiver(binary, destination, credentials, *options, env=None, advertise=False, address=BATCH_LOOPBACK):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family) as reserve:
        reserve.bind((address, 0))
        port = reserve.getsockname()[1]
    command = [binary, "receive-batch", address, str(port), destination,
               *credentials, *options]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0) as process:
        try:
            if advertise:
                assert select.select([process.stderr], [], [], 5)[0], "Advertisement timed out"
                assert b"Use a manual IP address and port" in process.stderr.readline()
            assert select.select([process.stderr], [], [], 5)[0], "Batch readiness timed out"
            assert process.stderr.readline() == b"Waiting for one authenticated batch.\n"
            yield process, port
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def test_batches(binary, root, large):
    alice_root, bob_root = root / "alice-instance", root / "bob-instance"
    alice_root.mkdir(mode=0o700)
    bob_root.mkdir(mode=0o700)
    alice = (*identity(alice_root, "alice"), alice_root / "bob-trust.pem")
    bob = (*identity(bob_root, "bob"), bob_root / "alice-trust.pem")
    enroll(binary, bob[0], alice[2])
    enroll(binary, alice[0], bob[2])
    source = alice_root / "files"
    destination = bob_root / "files"
    source.mkdir()
    destination.mkdir()
    empty = source / "empty"
    payload = source / "café.bin"
    empty.touch()
    if large:
        with payload.open("wb") as stream:
            stream.seek(4295032832)
            stream.write(b"x")
    else:
        payload.write_bytes(b"batch payload" * 20000)

    diagnostics = bob_root / "diagnostics"
    diagnostics.mkdir(mode=0o700)
    env = {**os.environ, "ARTERY_DOWNLOAD_DIR": str(destination),
           "ARTERY_DIAGNOSTICS_DIR": str(diagnostics)}
    record = diagnostics / "artery-last-operation"
    sender_diagnostics = alice_root / "diagnostics"
    sender_diagnostics.mkdir(mode=0o700)
    sender_env = {**os.environ, "ARTERY_DIAGNOSTICS_DIR": str(sender_diagnostics)}

    for answer, flags, expected in ((b"no\n", (), None),
                                     (b"yes\n", ("--name", "Bob"), b"2 completed, 0 skipped"),
                                     (b"yes\n", ("--skip",), b"0 completed, 2 skipped")):
        with batch_receiver(binary, "--default", bob, *flags, env=env,
                            advertise=flags[:1] == ("--name",)) as (receiver_process, port):
            command = [binary, "send-batch", BATCH_LOOPBACK, str(port), *alice, empty, payload]
            with subprocess.Popen(command, stderr=subprocess.PIPE, env=sender_env) as sender_process:
                _, receiver_output = receiver_process.communicate(answer, timeout=180)
                _, sender_output = sender_process.communicate(timeout=180)
            assert b"Authenticated offer for 2 files" in receiver_output, receiver_output
            assert record.read_bytes() == (b"receive ok\n" if expected else b"receive failed\n")
            assert record.stat().st_mode & 0o777 == 0o600
            if expected is None:
                assert receiver_process.returncode == sender_process.returncode == 1
                assert b"declined the offer" in sender_output, sender_output
                assert not list(destination.iterdir())
            else:
                assert receiver_process.returncode == sender_process.returncode == 0, (receiver_output, sender_output)
                assert expected in receiver_output and expected in sender_output
                for file in (empty, payload):
                    assert sha256(destination / file.name) == sha256(file)
    assert (sender_diagnostics / "artery-last-operation").read_bytes() == b"send ok\n"
    long_file = source / ("é" * 127 + "x")
    long_file.write_bytes(b"rename payload")
    existing = destination / long_file.name
    existing.write_bytes(b"existing file")
    renamed = destination / ("é" * 126 + ".1")
    with batch_receiver(binary, destination, bob) as (receiver_process, port):
        command = [binary, "send-batch", BATCH_LOOPBACK, str(port), *alice, long_file]
        with subprocess.Popen(command, stderr=subprocess.PIPE, env=sender_env) as sender_process:
            _, receiver_output = receiver_process.communicate(b"yes\n", timeout=20)
            expect_exit(sender_process, b"1 completed, 0 skipped", status=0)
        assert receiver_process.returncode == 0, receiver_output
        assert f"saved as {renamed.name}.".encode() in receiver_output
    assert existing.read_bytes() == b"existing file"
    assert sha256(renamed) == sha256(long_file)

    for invalid in (b"ART\x02\x00\x01", b"ART\x03\x00\x81",
                    b"ART\x03\x00\x01" + struct.pack(">QH", 1, 2) + b".."):
        with batch_receiver(binary, destination, bob) as (process, port):
            with peer(port, bob[0], alice[:2], BATCH_LOOPBACK) as conn:
                conn.sendall(invalid)
                error = expect_exit(process, b"Invalid transfer")
                assert b"Authenticated offer" not in error
    with batch_receiver(binary, destination, bob) as (process, port):
        with peer(port, bob[0], alice[:2], BATCH_LOOPBACK) as conn:
            name = b"corrupt"
            conn.sendall(b"ART\x03\x00\x01" + struct.pack(">QH", 1, len(name)) + name)
            process.stdin.write(b"yes\n")
            process.stdin.flush()
            assert conn.recv(1) == b"\x01"
            assert conn.recv(1) == b"\x01"
            conn.sendall(b"x\x03" + bytes(32))
            expect_exit(process, b"did not match the SHA-256 digest")
        assert not (destination / "corrupt").exists()
    with batch_receiver(binary, destination, bob) as (process, port):
        error = run(binary, "send-batch", BATCH_LOOPBACK, str(port),
                    alice[0], alice[1], alice[0], empty, success=False)
        assert b"TLS authentication" in error, error
        error = expect_exit(process, b"TLS authentication")
        assert b"Authenticated offer" not in error
    with socket.socket() as closed_port:
        closed_port.bind((BATCH_LOOPBACK, 0))
        error = run(binary, "send-batch", BATCH_LOOPBACK,
                    str(closed_port.getsockname()[1]), *alice, empty, success=False)
        assert b"Check the address and port" in error, error

    ipv6_flags = ("--name", "Hidden receiver")
    ipv6_env = {**os.environ, "ARTERY_VISIBILITY": "hidden"}
    with batch_receiver(binary, destination, bob, *ipv6_flags, env=ipv6_env, address="::1") as (incoming, port):
        with subprocess.Popen([binary, "send-batch", "::1", str(port), *alice, empty],
                              stderr=subprocess.PIPE) as outgoing:
            _, rx = incoming.communicate(b"yes\n", timeout=15)
            _, tx = outgoing.communicate(timeout=15)
        assert incoming.returncode == outgoing.returncode == 0, (rx, tx)
        assert b"advertise" not in rx
        assert sha256(destination / "empty.1") == sha256(empty)

    outside = bob_root / "unexpected"
    outside.symlink_to(destination, target_is_directory=True)
    error = run(binary, "receive-batch", BATCH_LOOPBACK, "47691", outside, *bob, success=False)
    assert b"without symlinks or parent traversal" in error, error

    subprocess.run([binary, "clear-diagnostics"], env=env, capture_output=True, check=True)
    assert not record.exists()
    assert {file.name for file in destination.iterdir()} == {
        empty.name, "empty.1", payload.name, existing.name, renamed.name,
    }
    print("Batch approval, rejection, file integrity, collisions, malformed manifests, "
          "default directory and diagnostic deletion passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--large", action="store_true")
    args = parser.parse_args()
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="artery-r02-") as scratch:
        root = Path(scratch)
        alice, bob, stranger = (identity(root, name) for name in ("alice", "bob", "stranger"))
        expired = identity(root, "expired", expired=True)
        alice_pin, bob_pin = root / "alice-trust.pem", root / "bob-trust.pem"
        run(binary, "enroll", alice[0], "0" * 64, alice_pin, success=False)
        enroll(binary, alice[1], alice_pin, success=False)
        enroll(binary, alice[0], alice_pin)
        enroll(binary, bob[0], bob_pin)
        enroll(binary, stranger[0], alice_pin, success=False)
        test_transfers(binary, root, (*alice, bob_pin), (*bob, alice_pin), args.large)
        test_batches(binary, root, args.large)
        test_rejections(binary, root, alice, (*bob, alice_pin), stranger, expired)


if __name__ == "__main__":
    main()
