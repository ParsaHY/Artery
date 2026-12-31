"""Check private preferences, bounded history, and authenticated auto-accept."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from loopback import BATCH_LOOPBACK, batch_receiver, enroll, identity, sha256


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="artery-settings-") as scratch:
        root = Path(scratch)
        settings = root / "settings"
        settings.mkdir(mode=0o700)
        destination = root / "destination"
        destination.mkdir()
        source = root / "file"
        source.write_bytes(b"test")
        sender = (*identity(root, "sender"), root / "receiver-pin.pem")
        receiver = (*identity(root, "receiver"), root / "sender-pin.pem")
        enroll(binary, receiver[0], sender[2])
        enroll(binary, sender[0], receiver[2])
        env = {**os.environ, "ARTERY_CONFIG_DIR": str(settings)}

        def command(*args):
            return subprocess.run([binary, *args], env=env, capture_output=True, check=True).stderr

        def send(answer, credentials=receiver):
            with batch_receiver(binary, "--default", credentials, env=env) as (incoming, port):
                with subprocess.Popen([binary, "send-batch", BATCH_LOOPBACK, str(port), *sender, source],
                                      stderr=subprocess.PIPE) as outgoing:
                    _, rx = incoming.communicate(answer, timeout=15)
                    _, tx = outgoing.communicate(timeout=15)
                return incoming.returncode, outgoing.returncode, rx, tx

        command("preferences", "set", "download-dir", destination)
        command("preferences", "set", "visibility", "hidden")
        command("preferences", "set", "history-limit", "2")
        assert b"visibility=hidden" in command("preferences", "show")
        assert b"disabled" in command("trust-policy", receiver[2])
        result = send(b"no\n")
        assert result[:2] == (1, 1) and b"Enter yes" in result[2], result

        command("trust", "add", "sender", sender[0], sha256(sender[0]).hex())
        assert command("trust", "list") == b"@sender\n"
        command("trust-policy", "@sender", "on")
        result = send(None, (*receiver[:2], "@sender"))
        assert result[:2] == (0, 0) and b"auto-accept policy" in result[2], result
        assert (destination / source.name).read_bytes() == b"test"

        with batch_receiver(binary, "--default", (*receiver[:2], "@sender"), env=env) as (incoming, port):
            command("trust", "remove", "sender")
            outgoing = subprocess.run([binary, "send-batch", BATCH_LOOPBACK, str(port), *sender, source],
                                      capture_output=True, timeout=15)
            _, output = incoming.communicate(b"yes\n", timeout=15)
            assert incoming.returncode == outgoing.returncode == 1, (output, outgoing.stderr)
            assert not (destination / "file.1").exists()

        assert not command("trust", "list")
        assert b"disabled" in command("trust-policy", receiver[2])
        result = send(b"no\n")
        assert result[:2] == (1, 1) and b"Enter yes" in result[2], result

        assert command("history").splitlines() == [b"receive failed", b"receive failed"]
        command("history", "clear")
        assert not command("history")
        command("preferences", "reset")
        assert b"visibility=(default)" in command("preferences", "show")
        assert (destination / source.name).read_bytes() == b"test"
    print("Preferences, bounded history, and opt-in/revoked auto-accept passed")


if __name__ == "__main__":
    main()
