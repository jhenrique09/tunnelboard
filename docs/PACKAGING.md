# Packaging and releases

What the desktop artifacts contain, how a package behaves when it is removed, and how
an internal build or a release is started.

- [Packages](#packages)
- [Removal](#removal)
- [Internal builds](#internal-builds)
- [Releases](#releases)
- [Build identity](#build-identity)
- [Project identity](#project-identity)

## Packages

The desktop dependency pins pywebview to upstream commit
`3b5606715bb35467d96a3d831de37b920af4e993` on `master`, including the macOS
multi-monitor drag correction from [PR #1828](https://github.com/r0x0r/pywebview/pull/1828),
which no release carries yet, and the asset server's `Host` check and its fallback
when its fixed port is taken.
The application retains its frameless window on all desktop platforms.

Native packages use the TunnelBoard identity throughout:

- application bundle: `TunnelBoard.app` on macOS;
- bundle identifier: `app.tunnelboard.desktop`;
- executable and onedir bundle: `TunnelBoard`;
- release artifacts: `tunnelboard-<version>-<target>`;
- application and tray assets: `packaging/icons/`.

The native release matrix is macOS 26 arm64 and x86_64, Ubuntu x86_64 and arm64,
Fedora Workstation 44 x86_64 and aarch64, and Windows 11 x86_64 and arm64; Setup
refuses to install on Windows 10. Windows users install the WiX Burn Setup
executable. The MSI it installs is built and tested with it, but is not published
on its own. Setup follows the Windows display language, in English or
Brazilian Portuguese; `/lang 1033` or `/lang 1046` chooses one, and the MSI's own
messages are in English. Ubuntu uses DEB and Fedora uses RPM packages, all with
native launcher, icon, dependency, upgrade, and uninstall integration. ZIP and
TAR.GZ remain unmanaged portable alternatives for advanced users; each Linux
TAR.GZ includes `uninstall-tunnelboard`.

## Removal

Installing the desktop application never installs or starts TunnelBoard Routing
Service. That privileged service remains an explicit UI setup action. Native package
removal and the portable Linux uninstaller stop and remove configured TunnelBoard
container names and registered driver image references, then remove the independently
installed routing service and its protected sing-box copy. The cleanup preserves
AppData, imported profiles, credentials, and the database. On macOS, use **Prepare uninstall** in Settings before
quitting the app and moving it to the Trash because Finder provides no application
uninstall hook.

Container cleanup during package removal is best effort on every platform: a stopped
container runtime or an invalid `clients.json` is reported, and removal continues.
The routing service's own directories (its executables, state and logs) are removed
once empty. On Linux, the same step removes the rootful Podman service an operator set
up for Fortinet connections; removing only the routing service from the application
keeps it. Installing another Windows build over an existing one, including a build
of the same version, replaces it without this cleanup. Two limits apply to the per-user cleanup:

- Linux package removal looks for each user's configuration only under
  `~/.local/share/tunnelboard`. A configuration kept under a custom
  `XDG_DATA_HOME` is not cleaned; stop its connections, or run the installed
  `TunnelBoard` executable with `--uninstall-cleanup-runtime --config <path>` as
  that user, before removing the package.
- On Windows, the MSI cleans the containers and images of the user who runs the
  uninstall only, from that user's AppData. Other users of the same machine should
  stop their connections before an administrator removes TunnelBoard.

## Internal builds

Pushes, pull requests, and manual Desktop CI runs perform validation only.
For internal testing on another machine, open **Actions > Desktop Build > Run
workflow**, choose a branch and one platform: `windows-x86_64` (the default),
`windows-arm64`, `macos-arm64`, `macos-x86_64`, `linux-x86_64`, or `linux-arm64`.
Only the selected platform and its required driver architecture are built. Windows
includes ZIP and Setup; Linux includes TAR.GZ, DEB, and RPM; macOS includes DMG.
These builds are unsigned and require no release signing secrets. Download the
`desktop-<platform>` artifact from the completed run's **Artifacts** section; Linux
RPMs are in `desktop-rpm-<platform>`. Every Linux package is also installed,
diagnosed, and removed in pristine containers: the RPM on Fedora 44 and 45, the DEB on
Debian 12 and 13 and Ubuntu 22.04 and 24.04. Artifacts are retained for one day. No
tag or GitHub Release is created. For example:

```sh
gh workflow run desktop-build.yml --ref main -f platform=windows-x86_64
```

## Releases

To publish a release, start **Actions > Desktop Release > Run workflow** from `main`
with a release version. For example:

```sh
gh workflow run desktop-release.yml --ref main -f version=1.2.3
```

The `platforms` input defaults to `all`. Choose `macos` to publish only the unsigned
`macos-arm64` and `macos-x86_64` artifacts: the Linux, Windows, and RPM jobs are
skipped, both driver-image architectures are still built because the two macOS
targets consume them, and the release notes state that Linux and Windows packages
are not included. Every check that applies to the macOS artifacts still runs. A
published release is immutable, so the other platforms then need a later version:

```sh
gh workflow run desktop-release.yml --ref main -f version=1.2.3 -f platforms=macos
```

The manually started release workflow verifies the
embedded multi-image driver archive by size and SHA-256, and every image in it by
platform, reference, and loaded image ID, attests
Linux TAR.GZ, DEB, and RPM artifacts, and publishes the verified matrix as durable
GitHub Release assets. No package is signed, and the release notes say so. The build
scripts can still sign Windows and RPM packages when `--unsigned` is omitted and a
certificate or key is available.
Normal releases are started manually from `main` with a strict SemVer input; after
all gates pass, the workflow creates the annotated `v<version>` tag and an immutable
published release automatically. Existing published assets are never overwritten.

## Build identity

**About TunnelBoard** shows `dev` for a source checkout, `0.0.0-ci.<run_number>` for
internal Desktop Build artifacts, or the SemVer release version,
together with the development or release channel, short source commit, and native
target. The same release identity is embedded in package metadata, including Windows
executable properties, but is never written to mutable application configuration.

## Project identity

The canonical product origin is [tunnelboard.app](https://tunnelboard.app). Current
documentation, downloads, and status services use subdomains of that origin only
when those services actually exist. Repository and DNS renames are owner-operated
external actions and are not performed by build or validation scripts.
