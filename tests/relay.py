"""Bounded loopback relay for connection interruption and pacing tests."""

from contextlib import contextmanager
import socket
from threading import Event, Thread
import time

from loopback import BATCH_LOOPBACK


@contextmanager
def relay(target_port, *, drop_after=None, bytes_per_second=None):
    """Relay one connection, or drop its upload and permit one reconnect."""
    with socket.socket() as listener:
        listener.bind((BATCH_LOOPBACK, 0))
        listener.listen(1)
        listener.settimeout(0.2)
        totals = [0, 0]
        stopped = Event()
        errors = []

        def forward(client, server, limit):
            start = time.monotonic()
            sent = 0
            active = Event()
            sources = (client, server)

            def pump(direction):
                connection, opposite = sources[direction], sources[1 - direction]
                nonlocal sent
                try:
                    while not active.is_set() and not stopped.is_set():
                        count = min(65536, limit - sent) if direction == 0 and limit else 65536
                        packet = connection.recv(count)
                        if not packet:
                            opposite.shutdown(socket.SHUT_WR)
                            return
                        if direction == 0:
                            sent += len(packet)
                            if bytes_per_second:
                                delay = sent / bytes_per_second - (time.monotonic() - start)
                                if delay > 0 and stopped.wait(delay):
                                    return
                        opposite.sendall(packet)
                        totals[direction] += len(packet)
                        if direction == 0 and limit and sent >= limit:
                            active.set()
                            for sock in sources:
                                sock.shutdown(socket.SHUT_RDWR)
                            return
                except OSError:
                    # The intentionally cut session can reset either socket.
                    if not active.is_set() and not stopped.is_set():
                        errors.append("relay socket closed unexpectedly")

            download = Thread(target=pump, args=(1,))
            download.start()
            pump(0)
            download.join(timeout=10)
            if download.is_alive():
                active.set()
                server.shutdown(socket.SHUT_RDWR)
                download.join(timeout=2)

        def serve():
            for attempt in range(2 if drop_after else 1):
                while not stopped.is_set():
                    try:
                        client, _ = listener.accept()
                        break
                    except TimeoutError:
                        continue
                else:
                    return
                with client:
                    try:
                        with socket.create_connection((BATCH_LOOPBACK, int(target_port)), timeout=10) as server:
                            client.settimeout(10)
                            forward(client, server, drop_after if attempt == 0 else None)
                    except OSError as error:
                        errors.append(str(error))

        worker = Thread(target=serve)
        worker.start()
        try:
            yield listener.getsockname()[1], totals
        finally:
            stopped.set()
            worker.join(timeout=12)
            assert not worker.is_alive(), "relay did not stop"
            assert not errors, errors
