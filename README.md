# Artery

Artery is a local-first file-sharing application in development. Blood is the
primary language for the transfer engine. The initial development target is a
controlled Linux CLI prototype.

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
The reference host used glibc 2.39.

For a Blood package, run the following from its package directory:

```sh
blood check
blood test
blood build --release
```

These commands passed previously for a standalone starter package on WSL2
Linux. This repository currently has no Blood package to build or test. Native
Windows execution and dependency locking and offline dependency resolution
remain to be verified.
