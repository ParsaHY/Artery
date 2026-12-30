# Artery

Artery is a local-first file-sharing application in development. Blood is the
primary language for the transfer engine. The controlled Linux CLI prototype
transfers one synthetic file over IPv4 loopback.

## Development setup

The reference environment is x86-64 WSL2 Linux with Git and Blood 0.0.28.
Use an existing installation of the pinned Blood release. If Blood is installed
in the default per-user directory and is missing from your PATH, run:

```sh
export PATH="$HOME/.blood/bin:$PATH"
```

Verify the installation before working on Artery:

```sh
git --version
blood --version
```

Expected Blood version: `blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)`.

From the repository root:

```sh
mkdir -p build
blood check
blood test
blood build --release -o build/artery
```

## Loopback transfer

Use synthetic data in a private scratch directory. The prototype uses plaintext
TCP, with no peer authentication or protocol-level integrity check. Both
commands accept only numeric IPv4 loopback addresses.

Create a synthetic source, then start a one-shot receiver in one terminal:

```sh
scratch=$(mktemp -d)
printf 'Artery test\n' > "$scratch/source.bin"
printf 'Scratch directory: %s\n' "$scratch"
./build/artery receive 127.0.0.1 47691 "$scratch/received.bin" --accept
```

In a second terminal, set `scratch` to the directory printed above and run:

```sh
./build/artery send 127.0.0.1 47691 "$scratch/source.bin"
sha256sum "$scratch/source.bin" "$scratch/received.bin"
```

The receiver authorizes one connection with `--accept` and chooses the output
path locally. The sender waits for acceptance before sending file contents.
The receiver creates an owner-only temporary file beside the destination. It
publishes the complete file without replacing an existing entry. Use a
destination on a filesystem that supports hard links and a directory you
control. Start the sender within ten seconds of launching the receiver.

Network waits time out after about ten seconds of inactivity. Ctrl-C or SIGTERM
cancels while the process is listening or transferring. Errors before
publication normally remove the temporary file. A forced kill or crash can leave
a staging file, and a disconnect after publication can prevent the sender from
receiving confirmation. Publication is atomic, with no power-loss durability
guarantee.

## Validation

The loopback test requires Python 3.11 or newer and GNU `time`. The optional
large case needs roughly 4.1 GiB of available scratch storage.

```sh
python3 tests/loopback.py build/artery
python3 tests/loopback.py build/artery --large
```
