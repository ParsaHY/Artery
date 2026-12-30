# Artery

Artery is a local-first file-sharing application in development. Its Linux CLI
prototype transfers one ordinary file over IPv4 loopback using mutually
authenticated TLS 1.3. Use synthetic data in a private scratch directory.

## Development setup

Use Blood 0.0.28, a C compiler, and the OpenSSL 3 development headers and
libraries for the Linux host. The reference build is x86-64 Ubuntu 24.04 under
WSL2 with OpenSSL 3.0.13. OpenSSL versions and package names depend on the host.
On Ubuntu, the development package is `libssl-dev`. The CLI dynamically links
OpenSSL's TLS and crypto libraries. The integration suite also uses the
`openssl` command and Python 3.11 or newer.

Verify the Blood installation and build from the repository root:

```sh
blood --version
openssl version
mkdir -p build
blood check
blood test
blood build --release -o build/artery
```

The reference Blood version reports
`blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)`.

## Create and pair two test identities

Use an owner-only directory to store each device's key and trust records.
These commands create two disposable identities on a single host for a loopback
test. Each device normally provisions and keeps its own private key.

```sh
umask 077
scratch=$(mktemp -d)
for peer in alice bob; do
    openssl req -x509 -newkey ed25519 -nodes -days 2 \
        -subj "/CN=$peer" -addext basicConstraints=critical,CA:FALSE \
        -keyout "$scratch/$peer.key" -out "$scratch/$peer.pem"
done
sha256sum "$scratch/alice.pem" "$scratch/bob.pem"
```

For each peer, obtain the full SHA-256 of its **public certificate file**
through an authenticated out-of-band channel, such as in-person comparison.
The example uses the hashes shown by the local command above. Enrollment
checks the exact PEM bytes against the supplied lowercase hex digest and
creates a separate, owner-only trust record. It refuses to replace an existing
record. Each TLS connection validates the certificate and proves possession
of the corresponding private key on both sides.

```sh
./build/artery enroll "$scratch/alice.pem" VERIFIED_ALICE_SHA256 "$scratch/alice-trusted.pem"
./build/artery enroll "$scratch/bob.pem" VERIFIED_BOB_SHA256 "$scratch/bob-trusted.pem"
```

Replace `VERIFIED_ALICE_SHA256` and `VERIFIED_BOB_SHA256` before running the
commands. Keep keys on their respective devices. If a certificate expires or
changes, explicitly verify and enroll the replacement into a new trust
record. Stop using a record to revoke it for future sessions.

## Transfer a file

Create a synthetic file and start the one-shot receiver as Bob. Reserve the
destination directory for the local operator and use a filesystem with
hard-link support.

```sh
printf 'Artery test\n' > "$scratch/source.bin"
./build/artery receive 127.0.0.1 47691 "$scratch/received.bin" \
    "$scratch/bob.pem" "$scratch/bob.key" "$scratch/alice-trusted.pem" --accept
```

In a second terminal, use the same scratch path and start Alice within ten
seconds:

```sh
./build/artery send 127.0.0.1 47691 "$scratch/source.bin" \
    "$scratch/alice.pem" "$scratch/alice.key" "$scratch/bob-trusted.pem"
sha256sum "$scratch/source.bin" "$scratch/received.bin"
```

Both terminals show bytes and percentage, with speed and estimated time
remaining once a sample is available. Verification starts after the payload
has streamed. The completion message follows integrity verification and
publication.

The receiver chooses the destination locally. On collision, it tries suffixes
`.1` through `.100` by default. Append `--skip` to decline collisions or
`--overwrite` to authorize replacement of an ordinary file. The received
length and SHA-256 must match before the staged file is published. Ctrl-C or
SIGTERM cancels a network wait. Errors before publication remove the staged
file during normal cleanup. A process crash can leave staging files, and a
disconnect after publication can prevent the sender from receiving
confirmation. Publication has no power-loss durability guarantee.

## Validation

```sh
python3 tests/loopback.py build/artery
python3 tests/loopback.py build/artery --large
```

The large case requires about 4.1 GiB of scratch storage. Use the suite on
Linux with `/proc/self/fd` available.
