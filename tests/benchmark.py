"""Measure synthetic WSL2 loopback workloads with GNU time and independent hashes."""

import argparse
import hashlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import struct
import os
import re
from pathlib import Path
import platform
import select
import socket
import subprocess
import tempfile
import time

from loopback import BATCH_LOOPBACK, batch_receiver, enroll, identity, peer, sha256
from recovery import read_exact
from relay import relay


def stage_prefix(binary, destination, sender, receiver, source, digest, env, size):
    info = source.stat()
    name = source.name.encode()
    manifest = (b"ART\x04\x80\x01" + struct.pack(">QqH", info.st_size, info.st_mtime_ns, len(name)) +
                digest + name)
    with batch_receiver(binary, destination, receiver, env=env) as (incoming, port):
        with peer(port, receiver[0], sender[:2], BATCH_LOOPBACK) as connection:
            connection.sendall(manifest)
            incoming.stdin.write(b"yes\n")
            incoming.stdin.flush()
            assert read_exact(connection, 41)[0] == 1
            with source.open("rb") as stream:
                remaining = size
                while remaining:
                    block = stream.read(min(remaining, 256 * 1024))
                    assert block
                    connection.sendall(block)
                    remaining -= len(block)
        _, log = incoming.communicate(timeout=15)
        assert incoming.returncode == 1, log
    record = Path(env["ARTERY_RECOVERY_DIR"]) / "checkpoint"
    assert struct.unpack_from(">Q", record.read_bytes(), 40)[0] == size


def measure(binary, root, sender, receiver, command, sources, expected, env=None, prepare=None, pace=None):
    root.mkdir()
    destination = root / "destination"
    destination.mkdir()
    if prepare is not None:
        prepare(destination)
    with socket.socket() as reserve:
        reserve.bind((BATCH_LOOPBACK, 0))
        port = str(reserve.getsockname()[1])
    receiver_env = {**(env or os.environ), "ARTERY_STATS": "1"}
    with subprocess.Popen(
        ["/usr/bin/time", "-f", "%U %S %M", "-o", root / "receive.time",
         binary, "receive-batch", BATCH_LOOPBACK, port, destination, *receiver],
        stdin=subprocess.PIPE, stderr=subprocess.PIPE, env=receiver_env,
    ) as incoming:
        assert select.select([incoming.stderr], [], [], 5)[0]
        assert b"Waiting for" in incoming.stderr.readline()
        route = relay(port, bytes_per_second=pace) if pace else nullcontext((port, None))
        with route as (sender_port, wire_bytes):
            start = time.monotonic()
            with subprocess.Popen(
                ["/usr/bin/time", "-f", "%U %S %M", "-o", root / "send.time",
                 binary, command, BATCH_LOOPBACK, str(sender_port), *sender, *sources],
                stderr=subprocess.PIPE,
            ) as outgoing:
                _, rx = incoming.communicate(b"yes\n", timeout=90)
                _, tx = outgoing.communicate(timeout=90)
            finish = time.monotonic()
    assert incoming.returncode == outgoing.returncode == 0, (rx, tx)
    for path, digest in expected.items():
        assert sha256(destination / path) == digest, path

    def metrics(role):
        user, system, rss = (root / f"{role}.time").read_text().split()
        return {"user_s": float(user), "system_s": float(system), "rss_kib": int(rss)}

    result = {"elapsed_s": finish - start, "start_s": start, "finish_s": finish,
              "send": metrics("send"), "receive": metrics("receive")}
    first_payload = re.search(rb"Accepted-to-data ns: (\d+)", rx)
    if first_payload:
        result["accepted_to_first_payload_ns"] = int(first_payload[1])
    if wire_bytes is not None:
        result["tls_tcp_bytes"] = sum(wire_bytes)
    return result


def baselines(source, root, block):
    size = source.stat().st_size
    start = time.monotonic()
    with source.open("rb") as stream:
        assert sum(len(chunk) for chunk in iter(lambda: stream.read(len(block)), b"")) == size
    read_s = time.monotonic() - start
    start = time.monotonic()
    with (root / "storage-baseline").open("wb") as stream:
        for _ in range(size // len(block)):
            stream.write(block)
        stream.flush()
        os.fdatasync(stream.fileno())
    write_s = time.monotonic() - start
    with socket.socket() as listener:
        listener.bind((BATCH_LOOPBACK, 0))
        listener.listen(1)

        def drain():
            with listener.accept()[0] as connection:
                buffer = bytearray(len(block))
                received = 0
                while (count := connection.recv_into(buffer)) != 0:
                    received += count
                return received

        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(drain)
            with socket.create_connection(listener.getsockname()) as connection:
                start = time.monotonic()
                for _ in range(size // len(block)):
                    connection.sendall(block)
            assert result.result(timeout=10) == size
            network_s = time.monotonic() - start
    return {"workload": "baseline", "bytes": size, "cached_read_s": read_s,
            "synced_write_s": write_s, "plain_tcp_s": network_s}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--size-mib", type=int, default=128)
    parser.add_argument("--repetitions", type=int, default=3)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--large-only", action="store_true")
    selection.add_argument("--small-only", action="store_true")
    args = parser.parse_args()
    if args.repetitions < 1 or args.size_mib < 1:
        parser.error("size and repetitions must be positive")
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory(prefix="artery-benchmark-") as scratch:
        root = Path(scratch)
        sender = (*identity(root, "sender"), root / "receiver-pin.pem")
        receiver = (*identity(root, "receiver"), root / "sender-pin.pem")
        enroll(binary, receiver[0], sender[2])
        enroll(binary, sender[0], receiver[2])
        big = root / "large.bin"
        with big.open("wb") as stream:
            block = bytes(range(256)) * 4096
            for _ in range(args.size_mib):
                stream.write(block)
        large_digest = sha256(big)
        size = big.stat().st_size

        tree = root / "tree"
        (tree / "nested" / "empty").mkdir(parents=True)
        small_files = [tree / "nested" / f"small-{index:02}.bin" for index in range(64)]
        for index, source in enumerate(small_files):
            source.write_bytes(bytes([index]) * 4096)
        small_digests = {source.name: sha256(source) for source in small_files}
        mixed = tree / "mixed.bin"
        mixed.write_bytes(block * 8)
        tree_digests = {f"tree/nested/{key}": value for key, value in small_digests.items()}
        tree_digests["tree/mixed.bin"] = sha256(mixed)
        def digest_manifest(files):
            records = b"".join(name.encode() + b"\0" + digest for name, digest in sorted(files.items()))
            return hashlib.sha256(records).hexdigest()

        print(json.dumps({"kernel": platform.release(), "large_bytes": size, "large_sha256": large_digest.hex(),
                          "small_manifest_sha256": digest_manifest(small_digests),
                          "tree_manifest_sha256": digest_manifest(tree_digests)}), flush=True)
        workloads = [("large", "send-batch", [big], {big.name: large_digest}, size)]
        if not args.large_only:
            workloads.extend([
                ("small", "send-batch", small_files, small_digests, 64 * 4096),
                ("tree", "send-tree", [tree], tree_digests, mixed.stat().st_size + 64 * 4096),
            ])
        if args.small_only:
            workloads = [workload for workload in workloads if workload[0] == "small"]
        for iteration in range(args.repetitions):
            for name, command, sources, digests, payload in workloads:
                measurement = measure(binary, root / f"{name}-{iteration}", sender, receiver, command, sources, digests)
                print(json.dumps({"workload": name, "run": iteration + 1, "bytes": payload, **measurement}), flush=True)
            if args.large_only or args.small_only:
                continue
            print(json.dumps({"run": iteration + 1, **baselines(big, root, block)}), flush=True)
            pace = 4 * 1024 * 1024
            slow = measure(binary, root / f"slow-{iteration}", sender, receiver,
                           "send-batch", [mixed], {mixed.name: sha256(mixed)}, pace=pace)
            print(json.dumps({"workload": "paced", "run": iteration + 1, "bytes": mixed.stat().st_size,
                              "bytes_per_second_limit": pace, **slow}), flush=True)
            with ThreadPoolExecutor(max_workers=2) as pool:
                tasks = [
                    pool.submit(measure, binary, root / f"parallel-{iteration}-{flow}",
                                sender, receiver, "send-batch", [big], {big.name: large_digest})
                    for flow in range(2)
                ]
                measurements = [task.result() for task in tasks]
            elapsed = max(item["finish_s"] for item in measurements) - min(item["start_s"] for item in measurements)
            print(json.dumps({"workload": "parallel", "run": iteration + 1, "bytes": size * 2,
                              "elapsed_s": elapsed, "flows": measurements}), flush=True)
            state = root / f"state-{iteration}"
            state.mkdir(mode=0o700)
            env = {**os.environ, "ARTERY_RECOVERY_DIR": str(state)}
            result = measure(binary, root / f"recovery-{iteration}", sender, receiver,
                             "send-recoverable", [big], {big.name: large_digest}, env)
            print(json.dumps({"workload": "checkpointed", "run": iteration + 1, "bytes": size, **result}), flush=True)
            prefix = (size // (8 * 1024 * 1024)) * (4 * 1024 * 1024)
            if prefix:
                resume_state = root / f"resume-state-{iteration}"
                resume_state.mkdir(mode=0o700)
                resume_env = {**os.environ, "ARTERY_RECOVERY_DIR": str(resume_state)}
                def prepare(destination):
                    stage_prefix(binary, destination, sender, receiver, big, large_digest, resume_env, prefix)
                result = measure(binary, root / f"resume-{iteration}", sender, receiver,
                                 "send-recoverable", [big], {big.name: large_digest}, resume_env, prepare)
                print(json.dumps({"workload": "resume", "run": iteration + 1, "bytes": size - prefix,
                                  "revalidated_bytes": prefix, **result}), flush=True)


if __name__ == "__main__":
    main()
