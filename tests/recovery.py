"""Interrupt an authenticated v4 file and resume from a durable checkpoint."""

import hashlib
import os
import socket
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from loopback import BATCH_LOOPBACK, batch_receiver, enroll, identity, peer, run, sha256
from relay import relay


def reconnect(binary, destination, sender, receiver, source, env, answer=b"yes\n"):
    with batch_receiver(binary, destination, receiver, env=env) as (incoming, port):
        command = [binary, "send-recoverable", BATCH_LOOPBACK, str(port), *sender, source]
        with subprocess.Popen(command, stderr=subprocess.PIPE) as outgoing:
            _, receive_log = incoming.communicate(answer, timeout=30)
            _, send_log = outgoing.communicate(timeout=30)
        return incoming.returncode, outgoing.returncode, receive_log, send_log


def read_exact(connection, length):
    result = bytearray()
    while len(result) < length:
        data = connection.recv(length - len(result))
        assert data, result
        result.extend(data)
    return bytes(result)


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="artery-recovery-") as scratch:
        root = Path(scratch)
        sender = (*identity(root, "sender"), root / "receiver-pin.pem")
        receiver = (*identity(root, "receiver"), root / "sender-pin.pem")
        enroll(binary, receiver[0], sender[2])
        enroll(binary, sender[0], receiver[2])
        state = root / "state"
        state.mkdir(mode=0o700)
        destination = root / "receive"
        destination.mkdir()
        env = {**os.environ, "ARTERY_RECOVERY_DIR": str(state)}
        source = root / "source.bin"
        source_data = bytes(range(256)) * 20500
        source.write_bytes(source_data)
        timestamp = source.stat().st_mtime_ns
        size = len(source_data)
        name = source.name.encode()
        manifest = (b"ART\x04\x80\x01" + struct.pack(">QqH", size, timestamp, len(name)) +
                    hashlib.sha256(source_data).digest() + name)
        checkpoint = 4 * 1024 * 1024
        with batch_receiver(binary, destination, receiver, env=env) as (incoming, port):
            with peer(port, receiver[0], sender[:2], BATCH_LOOPBACK) as connection:
                connection.sendall(manifest)
                incoming.stdin.write(b"yes\n")
                incoming.stdin.flush()
                assert read_exact(connection, 41) == b"\x01" + bytes(8) + hashlib.sha256().digest()
                connection.sendall(source_data[:checkpoint + 50000])
                # Close before the declared length so publication cannot occur.
            _, log = incoming.communicate(timeout=10)
            assert incoming.returncode == 1, log
        assert not list(destination.iterdir())
        assert (state / "checkpoint").stat().st_mode & 0o777 == 0o600
        assert (state / "payload").stat().st_mode & 0o777 == 0o600
        assert struct.unpack_from(">Q", (state / "checkpoint").read_bytes(), 40)[0] == checkpoint

        stranger = (*identity(root, "stranger"), sender[2])
        stranger_pin = root / "stranger-pin.pem"
        enroll(binary, stranger[0], stranger_pin)
        result = reconnect(binary, destination, stranger, (*receiver[:2], stranger_pin), source, env)
        assert result[:2] == (1, 1) and b"checkpoint does not match" in result[2], result

        wrong_source = bytearray(source_data)
        wrong_source[0] ^= 1
        source.write_bytes(wrong_source)
        os.utime(source, ns=(timestamp, timestamp))
        result = reconnect(binary, destination, sender, receiver, source, env)
        assert result[:2] == (1, 1) and b"checkpoint does not match" in result[2], result
        source.write_bytes(source_data)
        os.utime(source, ns=(timestamp, timestamp))

        with (state / "payload").open("r+b") as staged:
            staged.write(bytes([source_data[0] ^ 1]))
        result = reconnect(binary, destination, sender, receiver, source, env)
        assert result[:2] == (1, 1) and b"checkpoint does not match" in result[2], result
        with (state / "payload").open("r+b") as staged:
            staged.write(source_data[:1])

        result = reconnect(binary, destination, sender, receiver, source, env)
        assert result[:2] == (0, 0) and f"{checkpoint}/{size}".encode() in result[3], result
        assert sha256(destination / source.name) == sha256(source)
        assert (destination / source.name).stat().st_mtime_ns == timestamp

        result = reconnect(binary, destination, sender, receiver, source, env)
        assert result[:2] == (0, 0) and f"{size}/{size}".encode() in result[3], result
        assert [path.name for path in destination.iterdir()] == [source.name]

        retry_state = root / "retry-state"
        retry_state.mkdir(mode=0o700)
        retry_destination = root / "retry-receive"
        retry_destination.mkdir()
        (retry_destination / source.name).write_bytes(b"existing file")
        retry_env = {**env, "ARTERY_RECOVERY_DIR": str(retry_state), "ARTERY_RECOVERY_RETRY": "1"}
        with batch_receiver(binary, retry_destination, receiver, env=retry_env) as (incoming, port):
            with relay(port, drop_after=checkpoint + 65536) as (relay_port, _):
                command = [binary, "send-recoverable", BATCH_LOOPBACK, str(relay_port), *sender, source]
                with subprocess.Popen(command, stderr=subprocess.PIPE) as outgoing:
                    _, receive_log = incoming.communicate(b"yes\nyes\n", timeout=30)
                    _, send_log = outgoing.communicate(timeout=30)
                assert incoming.returncode == outgoing.returncode == 0, (receive_log, send_log)
                assert b"Recovery connection attempt 2" in receive_log and b"Recovery connection attempt 2" in send_log
                assert f"{checkpoint}/{size}".encode() in send_log
        renamed = retry_destination / f"{source.name}.1"
        assert sha256(renamed) == sha256(source)
        assert (retry_destination / source.name).read_bytes() == b"existing file"
        assert reconnect(binary, retry_destination, sender, receiver, source, retry_env)[:2] == (0, 0)
        subprocess.run([binary, "clear-recovery"], env=retry_env, check=True)
        assert not list(retry_state.iterdir())
        assert sha256(renamed) == sha256(source)

        crash_state = root / "crash-state"
        crash_state.mkdir(mode=0o700)
        crash_destination = root / "crash-receive"
        crash_destination.mkdir()
        crash_env = {**env, "ARTERY_RECOVERY_DIR": str(crash_state)}
        with batch_receiver(binary, crash_destination, receiver, env=crash_env) as (incoming, port):
            with peer(port, receiver[0], sender[:2], BATCH_LOOPBACK) as connection:
                connection.sendall(manifest)
                incoming.stdin.write(b"yes\n")
                incoming.stdin.flush()
                assert read_exact(connection, 41)[0] == 1
                connection.sendall(source_data[:checkpoint + 10000])
                deadline = time.monotonic() + 5
                while struct.unpack_from(">Q", (crash_state / "checkpoint").read_bytes(), 40)[0] != checkpoint:
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
                incoming.kill()
                incoming.wait(timeout=5)
        assert not list(crash_destination.iterdir())
        assert reconnect(binary, crash_destination, sender, receiver, source, crash_env)[:2] == (0, 0)
        assert sha256(crash_destination / source.name) == sha256(source)

        with socket.socket() as bound:
            bound.bind((BATCH_LOOPBACK, 0))
            port = str(bound.getsockname()[1])
            log = run(binary, "send-recoverable", BATCH_LOOPBACK, port, *sender, source, success=False)
            assert log.count(b"Recovery connection attempt") == 2
            assert b"Recovery connections exhausted" in log

    print("Checkpoint interruption, source and staged-data rejection, resume, automatic retry and completion replay passed")


if __name__ == "__main__":
    main()
