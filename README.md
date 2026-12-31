# Artery

Artery is a local-first file-sharing application in development. Its Linux CLI
prototype offers version 3 batch transfers using mutually authenticated TLS 1.3
and IPv4. Use synthetic data and an isolated network. Controlled WSL2 loopback
is the current verified environment. VMware and physical LAN validation are pending.

## Development setup

Use Blood 0.0.28, a C compiler, and the OpenSSL 3 and Avahi client development
headers and libraries for the Linux host. The reference build is x86-64 Ubuntu 24.04 under
WSL2 with OpenSSL 3.0.13. OpenSSL versions and package names depend on the host.
On Ubuntu, install `libssl-dev` and `libavahi-client-dev` for builds.
An active `avahi-daemon` is needed for discovery. Manual IPv4 connections work
without the daemon. The CLI dynamically links OpenSSL and Avahi client libraries. The integration suite also uses the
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

## Offer a batch

Enroll both identities first. On the receiver, set an explicit bind address and
an existing destination directory. On loopback you can reuse the scratch
identities above. On an isolated LAN, keep each key on its own device and use the
receiver's IPv4 address in both commands.

```sh
mkdir "$scratch/downloads"
./build/artery receive-batch 127.0.0.1 47691 "$scratch/downloads" \
    "$scratch/bob.pem" "$scratch/bob.key" "$scratch/alice-trusted.pem"
```

In a second terminal, from the same working directory and with the same scratch
path, offer up to 128 ordinary files. Start the sender within ten seconds of the
receiver becoming ready.

```sh
printf 'first\n' > "$scratch/first.txt"
: > "$scratch/empty.txt"
./build/artery send-batch 127.0.0.1 47691 \
    "$scratch/alice.pem" "$scratch/alice.key" "$scratch/bob-trusted.pem" \
    "$scratch/first.txt" "$scratch/empty.txt"
```

The receiver displays the authenticated offer before opening any destination
file for writing. Enter `yes` within ten seconds to accept or press Enter to
reject. The receiver preserves valid UTF-8 filenames, with numbered renames on
collision by default, and reports the saved filename. For a name at the Linux
filename limit, it shortens the basename at a UTF-8 boundary to fit the suffix. Add `--skip` or `--overwrite` to apply that decision to the
batch. Previously verified and published files remain if a later file fails.
An interrupted transfer can be started again manually. A restart offers the
whole batch.

Set `ARTERY_DOWNLOAD_DIR` and pass `--default` in place of the explicit
directory to use a configured download location. For discovery on an isolated
LAN, add `--name NAME` to the receiver or set `ARTERY_DEVICE_NAME`. On the
sender run `artery discover` and use the reported address and port. Discovery
is a two-second snapshot of compatible IPv4 receivers and its labels are
unverified. Use the manual address and port if no receiver appears. Both
methods require the same verified trust records. Advertisement is scoped to
the interface matching the bind address and ends when the receiver exits.

To retain one redacted result locally, set `ARTERY_DIAGNOSTICS_DIR` to a
dedicated owner-only directory. The record contains only the operation category
and its exit outcome. Each operation replaces the previous record. Leave the
variable unset for zero retention. Run `artery clear-diagnostics` with the
variable set to remove the record.

## Transfer a file with the version 2 loopback prototype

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

### Directory transfers

Use `send-tree IP PORT CERT KEY TRUST_RECORD SOURCE [SOURCE ...]` with
`receive-batch` to transfer directory trees, including empty directories.
Both peers must support wire version 4. Use `send-batch` for ordinary-file
transfers to a version 3 receiver. The receiver presents the authenticated
offer for approval before creating directories or receiving file contents.

A tree offer is limited to 128 entries and 16 levels. Symlinks and special
files are rejected. File and directory modification times are applied on
successful completion. By default, an existing destination directory causes
the incoming root to receive a numbered name. With `--skip`, the existing
directory and its incoming subtree are skipped. An overwrite request
cannot replace or merge an existing directory. An interrupted transfer can
leave created directories and already verified files in the destination.

### Resume an interrupted file

Create a dedicated, empty owner-only directory on the same filesystem as the
receiver's destination and set `ARTERY_RECOVERY_DIR` to its path when starting
`receive-batch`. Send one ordinary file using
`send-recoverable IP PORT CERT KEY TRUST_RECORD SOURCE`. The receiver must
approve the offer. After disconnection, restart the receiver with the same
settings and rerun the sender with the same file. Only the bytes after the
last durable 4 MiB checkpoint are sent again. Both peers read and verify the
saved prefix, and the receiver checks the complete file before publishing it.

Use one private recovery directory per outstanding file. The record binds the
file and destination to the authenticated peer. Completed records are retained
so repeating the same operation can confirm publication without a duplicate.
After confirming the result, run `clear-recovery` with the same
`ARTERY_RECOVERY_DIR` or choose a new dedicated directory. Clearing recovery
keeps the published file. Recovery supports rename and skip for destination
collisions. Directory transfers currently use the ordinary tree command and
cannot resume.

Batch transfers accept IPv4 and IPv6 addresses. Pass a link-local IPv6
address with its numeric interface index, for example `fe80::1234%2`.
Use `ARTERY_VISIBILITY=hidden` to suppress receiver advertisement while
leaving manual connections available. Avahi can browse IPv4 and IPv6
across available interfaces. IPv6 transfer has been exercised over WSL2
loopback. Discovery on physical LANs still requires validation.

### Local preferences, trusted peers, and history

Set `ARTERY_CONFIG_DIR` to a dedicated owner-only directory. Use
`preferences set KEY VALUE` for `download-dir`, `device-name`, `visibility`,
or `history-limit`. The corresponding environment overrides still take
precedence. Use `preferences show` to inspect saved values and
`preferences reset` to clear them without touching received files, pins, or
history. History is opt-in with a limit from 1 to 32 outcomes. Use
`history clear` to delete past outcomes or set the limit to 0 to turn it off.

Enroll a named peer with `trust add NAME CERT VERIFIED_SHA256` after
verifying the certificate fingerprint independently. Use `@NAME` in
place of a trust record filename, `trust list` to view names, and
`trust remove NAME` to remove a named pin and its auto-accept policy.
An already running transfer can finish using the certificate it has
authenticated. `trust-policy TRUST_RECORD on` opts that pinned certificate
into automatic acceptance for batch offers. `trust-policy TRUST_RECORD off`
revokes automatic acceptance. Manual approval is the default.

The recoverable sender makes at most three connection attempts on eligible
transport failures. Set `ARTERY_RECOVERY_RETRY=1` on the receiver to let it
keep the listener available across up to three interrupted recovery attempts.
Each incoming attempt still requires manual approval unless that trusted
peer has opted-in auto-acceptance. Press Ctrl+C to stop retrying and leave
the last durable prefix available for manual recovery.

### Transfer queue

`artery queue` accepts up to 32 batch commands separated by `--next`.
Pass each command and its arguments as you would after `artery`, for
example `artery queue send-batch ... --next receive-batch ...`.
The queue runs one outgoing and one incoming transfer at a time. The
incoming transfer uses the terminal for approval when required. Ctrl+C
stops the active jobs and discards the in-memory queue.


Set `ARTERY_STATS=1` to print local batch payload bytes, elapsed time and
average throughput. Receivers also report the interval from per-file
acceptance to the first payload bytes. Recovery reports newly transferred
bytes from the successful attempt, with elapsed time including preparation
and retries.

### Loopback performance checks

Run `python3 tests/benchmark.py build/artery --size-mib 128 --repetitions 3`
against the release binary on Linux. The harness uses GNU time and temporary
synthetic files. It verifies SHA-256 after each transfer and prints JSON
measurements for ordinary, small-file, tree, paced, parallel and recoverable
workloads. It also measures local TCP throughput and cached reads and synced
writes. These results describe the host and loopback environment used.
