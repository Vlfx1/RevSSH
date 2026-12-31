# RevSSH v0.3.0

[![CI](https://github.com/Vlfx1/RevSSH/actions/workflows/ci.yml/badge.svg)](https://github.com/Vlfx1/RevSSH/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-v0.3.0-blue)
[![License](https://img.shields.io/badge/license-MITNC--1.1%20%28Source--Available%29-orange)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

RevSSH is a pure-Go, zero-third-party-dependency reverse-tunnel control plane for remote operations of Windows, Linux, and Android devices that have no public IP address—including remote ADB—built for secure access to industrial PCs and test terminals in laboratories and production lines.

## Overview

RevSSH keeps the data plane deliberately small. Each endpoint dials out with native OpenSSH `ssh -R` (or an SSHJ tunnel on Android), and the cloud OpenSSH server aggregates up to **254** devices on loopback slots `127.0.1.1..254:2222`. The Go control plane owns identity, two-step enrollment, approval, online revocation, host-key lookup, restricted shell policy, and `ssh` configuration rendering; it does not proxy application bytes.

The result is a device pool that is reachable as ordinary `ssh <alias>` sessions while devices stay unrouted and never accept inbound connections. A separate `kind=adb` path exposes approved Android devices to a narrowly scoped `revssh adb <alias>` command.

## Architecture

```mermaid
flowchart LR
    subgraph endpoints["Endpoints without public IP"]
        PC["Windows / Linux<br/>revssh-client"]
        AND["Android<br/>dev.revssh.android"]
    end

    SSHD["Cloud OpenSSH<br/>tunnel-r account"]
    POOL["Loopback slot pool<br/>127.0.1.1..254:2222"]
    OPS["Cloud operator<br/>ssh alias / revssh adb alias"]
    CTRL["revssh server<br/>registry, approval, revocation<br/>AuthorizedKeysCommand, restricted shell"]

    PC -->|"native ssh -R"| SSHD
    AND -->|"SSHJ -R"| SSHD
    SSHD --> POOL
    POOL --> OPS
    CTRL -.->|"AuthorizedKeysCommand"| SSHD
    OPS -.->|"approve / revoke / render"| CTRL
```

- **Static Go control plane.** Go 1.22+ standard library only, `CGO_ENABLED=0`, no third-party Go modules, and no runtime dependency beyond the system OpenSSH data plane.
- **Single-node slot budget.** All devices share port `2222` and are separated by loopback address, giving one node a hard ceiling of **254** device slots (`127.0.1.1` through `127.0.1.254`).
- **One identity per device.** Device Ed25519 keys are generated on the endpoint, enrolled through a restricted fleet key, and only become usable after explicit approval. Revocation is effective online without editing `authorized_keys`.
- **Narrow shared contract.** The two Go binaries share only `code/internal/contract`, which has zero `init()` functions, zero package-level mutable globals, a frozen AST declaration whitelist, and a dependency whitelist enforced by tests and release gates.
- **Least-privilege transport account.** The `tunnel-r` account has no TTY, agent forwarding, X11, or password authentication; `PermitListen` limits every device to its assigned loopback slot.
- **Explicit device kinds.** `kind=ssh` devices are rendered into `ssh` config and included in `revssh exec`; `kind=adb` devices are excluded from both and are reachable only through `revssh adb`.
- **Stable host identity.** Rendered SSH entries use `HostKeyAlias revssh-<alias>` so the cloud `known_hosts` entry follows the alias when a slot changes.

## Binaries and Runtime Roles

| Component | Artifact / target | Responsibilities |
|---|---|---|
| `revssh` | `linux/amd64`, ~4.2 MB | Cloud control plane: device registry, two-step approval and online revocation, `AuthorizedKeysCommand`, restricted shell, `ssh` configuration rendering, and the restricted `revssh adb` proxy. |
| `revssh-client` | `linux/amd64` ~4.2 MB; `linux/arm64` ~4.0 MB; `windows/amd64` ~4.6 MB | Thin endpoint client: `init` / `enroll` / `run` / `doctor` / `service`; native `ssh -R` tunnel; Windows Scheduled Task running as `SYSTEM` (survives lock screen) and Linux `systemd` autostart. |
| Android APK | `dev.revssh.android`, single APK | Native Android endpoint: independent `android/` Gradle subproject, zero Termux, SSHJ + Bouncy Castle, Keystore AES-GCM encrypted storage, 51-byte `ssh-ed25519` host-key constant-time pinning, Shizuku UserService + pure-Java local ADB (`A_AUTH` / `A_STLS` TLS 1.3), automatic `-R <slot>:2222:127.0.0.1:<adb_port>` tunnel within **≤60 s** of approval, and cloud access through `revssh adb <alias>`. |

The Go server and Go endpoint client are hard-isolated static binaries. The server never links the client package, and the client never links server, gate, registry, or SSH-config packages. The Android project is an independent Gradle build; it consumes only the wire-level enrollment and slot protocol and imports no Go server code.

## Build and Automated Release Gates

Build the four Go artifacts with the repository release script:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
```

The script builds in a clean staging directory and publishes `dist/` only after identity, symbol-stripping, dependency, checksum, and gate checks pass. The output set is deliberately closed: four binaries plus `SHA256SUMS` and `BUILDINFO`.

Build and test the Android project from its own directory:

```bash
cd android
./gradlew testDebugUnitTest lintDebug checkLineBudget assembleDebug
```

Five mechanical gates are enforced by `scripts/check_gates.ps1`:

| Gate | Check | Release invariant |
|---|---|---|
| 1 | Dependency whitelist | All three client targets use only the client and contract packages; the server never depends on the client. |
| 2 | Artifact leak and positive control | All **13** server feature needles are absent from every client artifact; the same-batch server artifact must hit **every** needle (`>0`) so a broken scanner cannot pass silently. |
| 3 | Zero tampering | No Defender exclusion changes and no registry `Run` persistence; `schtasks` is confined to service-management files. |
| 4 | Active documentation consistency | Active README, deployment, client-guide, and Android documents contain no retired command form or retired artifact name. |
| 5 | Android N-0 isolation | Android sources, scripts, and resources contain zero server package paths, zero server needles, and zero internal cloud-address residue. |

Run the gates with red-anchor self-tests, then run the independent secret and negative-security checks:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_gates.ps1 -SelfTest
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_secrets.ps1
```

`check_gates.ps1 -SelfTest` injects failures through the same code paths as the real gates and then runs the real gates. `-SelfTestOnly` is available when no `dist/` directory is present. `check_secrets.ps1` scans both Git history and the worktree for private keys and sensitive files. On the cloud host, `deploy/security_probes.sh` adds negative authentication and tunnel-isolation probes with positive controls.

## Quickstart

### 1. Deploy the cloud control plane

```bash
git clone https://github.com/Vlfx1/RevSSH.git
cd RevSSH
sudo bash deploy/install.sh --dry-run
sudo bash deploy/install.sh --binary /path/to/revssh-linux-amd64
sudo bash deploy/deploy_smoke.sh
revssh doctor
```

The installer verifies that the artifact is the server build, backs up and atomically replaces the installed binary, deploys the `tunnel-r` SSH policy, and reloads `sshd`. Use `--dry-run` first and read [deploy/README.md](deploy/README.md) for the full acceptance and rollback procedure.

### 2. Onboard a Windows or Linux endpoint

Place `revssh-client`, `client.json`, the restricted `fleet.key`, and `known_hosts` in one bootstrap directory. The device Ed25519 private key is generated locally by `init` and is never shipped in the bootstrap package.

```powershell
# Windows bootstrap directory
.\revssh-client.exe init
.\revssh-client.exe enroll
.\revssh-client.exe run
```

```bash
# Linux bootstrap directory
./revssh-client init
./revssh-client enroll
./revssh-client run
```

On the cloud host, inspect the pending request, approve the fingerprint with an alias, and connect:

```bash
revssh pending
revssh approve <fingerprint> --alias <alias>
ssh <alias>
```

The first default `run` installs the managed autostart path: a Windows Scheduled Task running as `SYSTEM` that reconnects after reboot and lock screen, or a Linux `systemd` unit. Use `revssh-client service install|status|start|stop|uninstall` for explicit lifecycle control. See [docs/guides/client-guide.md](docs/guides/client-guide.md) for bootstrap fields, service paths, and upgrade rules.

### 3. Onboard Android and use remote ADB

Build the debug APK from `android/`, prepare a bootstrap JSON using the placeholder template under [docs/examples/](docs/examples/), and import it into the app. The app generates its device key locally, enrolls automatically when unapproved, and never calls an external `ssh` or `adb` binary.

```bash
# Cloud host
revssh pending
revssh approve <fingerprint> --alias <name> --kind adb --target-port 5555
revssh ls
revssh status
revssh adb <name> shell getprop ro.product.model
revssh adb <name> --disconnect
```

After approval, the Android app claims a slot and establishes `-R <slot>:2222:127.0.0.1:<adb_port>` within **≤60 s**. The cloud command is intentionally narrow: the target must be an approved `kind=adb` device, the serial is always `<slot>:2222`, and global ADB options or ADB lifecycle subcommands are rejected. See [android/README.md](android/README.md) for the bootstrap schema, Shizuku and local-ADB boundaries, and first-time authorization guidance.

## Key Security and Design Decisions

- **Native OpenSSH instead of a custom transport.** The data plane is 100% `ssh -R`, so authentication, host-key verification, forwarding policy, and the familiar `ssh <alias>` workflow remain with OpenSSH. RevSSH adds only the identity, approval, revocation, and rendering control plane, which keeps the custom attack surface small and the wire behavior auditable.
- **Dual-binary isolation with a positive-control scanner.** The server and endpoint client are separate static binaries with separate package graphs. Gate 1 prevents dependency creep, while Gate 2 scans client artifacts for server needles and requires the same-batch server artifact to contain every needle. A scanner that silently stops matching therefore fails the release instead of producing a false green.
- **Zero-Termux Android with SSHJ and Shizuku.** The Android client is a native single APK, not a terminal wrapper. SSHJ plus an explicitly pinned Bouncy Castle provider provides the tunnel; Android Keystore AES-GCM protects stored material; a 51-byte `ssh-ed25519` wire pin is compared in constant time; and Shizuku UserService plus a pure-Java ADB client (`A_AUTH` / `A_STLS` TLS 1.3) keeps local ADB traffic on `127.0.0.1`.
- **Fail-closed security model.** Unknown fingerprints are never auto-approved, blacklisted keys stop retrying, host-key mismatches abort, malformed bootstrap input is rejected, and missing `known_hosts`, `adb`, or required privileges fail closed. The release process additionally refuses Defender or registry persistence tampering, enforces active-document consistency, and runs a full-history secret scan plus negative security probes.

## Verification and Testing

| Surface | Command | Verified scope |
|---|---|---|
| Go unit tests | `cd code && go test -race ./...` | **241** Go unit test functions across the server and endpoint client packages. |
| Android unit tests | `cd android && ./gradlew testDebugUnitTest` | **208** Android JUnit tests covering the tunnel state machine, host-key pinning, Keystore storage, Shizuku bridging, and local ADB protocol behavior. |
| Mechanical release gates | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_gates.ps1 -SelfTest` | All **5** gates plus their red-anchor self-tests. |
| Secret gate | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_secrets.ps1` | Full Git history and worktree scan for private keys and sensitive files. |
| Negative security probes | `sudo bash deploy/security_probes.sh ...` | Negative authentication, forwarding, and isolation probes with positive controls. |

## Documentation

- [Cloud deployment and verification](deploy/README.md)
- [Endpoint onboarding and service lifecycle](docs/guides/client-guide.md)
- [Android client and remote ADB](android/README.md)
- [Configuration and bootstrap examples](docs/examples/)
- [License](LICENSE)

## License

RevSSH is licensed under **MITNC-1.1 (Source-Available License, not OSI Open Source)**. See [LICENSE](LICENSE) for the full terms. Copyright and attribution: **Vlfx1**.
