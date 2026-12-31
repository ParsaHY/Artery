"""Exercise queued authenticated sends and an independent incoming slot."""

import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile

from loopback import BATCH_LOOPBACK, batch_receiver, enroll, identity, run, sha256


def port_number():
    with socket.socket() as sock:
        sock.bind((BATCH_LOOPBACK, 0))
        return str(sock.getsockname()[1])


def wait_log(process, marker):
    captured = bytearray()
    while marker not in captured:
        assert select.select([process.stderr], [], [], 5)[0], captured
        line = process.stderr.readline()
        assert line, captured
        captured.extend(line)
    return bytes(captured)


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="artery-queue-") as scratch:
        root = Path(scratch)
        alice = (*identity(root, "alice"), root / "bob-pin.pem")
        bob = (*identity(root, "bob"), root / "alice-pin.pem")
        enroll(binary, bob[0], alice[2])
        enroll(binary, alice[0], bob[2])
        source = root / "payload"
        source.write_bytes(bytes(range(256)) * 4097)
        destinations = [root / str(index) for index in range(3)]
        for destination in destinations:
            destination.mkdir()
        config = root / "config"
        config.mkdir(mode=0o700)
        env = {**os.environ, "ARTERY_CONFIG_DIR": str(config)}
        subprocess.run([binary, "preferences", "set", "history-limit", "8"], env=env, check=True)
        incoming_port = port_number()
        receive = ["receive-batch", BATCH_LOOPBACK, incoming_port, destinations[0], *alice]
        with (
            batch_receiver(binary, destinations[1], bob) as (first, first_port),
            batch_receiver(binary, destinations[2], bob) as (second, second_port),
        ):
            def send_to(port):
                return ["send-batch", BATCH_LOOPBACK, str(port), *alice, source]

            command = [binary, "queue", *receive, "--next", *send_to(first_port), "--next", *send_to(second_port)]
            with subprocess.Popen(command, stdin=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, env=env) as queue:
                wait_log(queue, b"Waiting for one authenticated batch.")
                # Keep the first outgoing offer waiting while the incoming slot completes.
                wait_log(first, b"Authenticated offer")
                queue.stdin.write(b"yes\n")
                queue.stdin.flush()
                run(binary, "send-batch", BATCH_LOOPBACK, incoming_port, *bob, source)
                assert sha256(destinations[0] / source.name) == sha256(source)
                assert not list(destinations[1].iterdir())
                _, rx1 = first.communicate(b"yes\n", timeout=15)
                _, rx2 = second.communicate(b"yes\n", timeout=15)
                _, log = queue.communicate(timeout=15)
                assert first.returncode == second.returncode == queue.returncode == 0, (rx1, rx2, log)
                assert b"Queue finished with 0 failed jobs" in log, log
        history = subprocess.run([binary, "history"], env=env, capture_output=True, check=True)
        assert history.stderr.splitlines() == [b"send ok", b"send ok", b"receive ok"], history.stderr
        for destination in destinations:
            assert sha256(destination / source.name) == sha256(source)

        with subprocess.Popen([binary, "queue", *receive], stdin=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as queue:
            wait_log(queue, b"Waiting for one authenticated batch.")
            queue.send_signal(signal.SIGTERM)
            _, output = queue.communicate(timeout=10)
            assert queue.returncode == 1 and b"Transfer cancelled" in output, output
        with socket.socket() as probe:
            assert probe.connect_ex((BATCH_LOOPBACK, int(incoming_port))) != 0
    print("Bounded send/receive queue, independent flow completion and child cancellation passed")


if __name__ == "__main__":
    main()
