# Building OS packages

## Introduction

`ggshield` is written in Python, and this sometimes makes deployment complicated.

To solve those deployment issues, we provide standalone `ggshield` executables, that do not require a Python interpreter. This documentation explains how these executables are produced.

The process of generating the packages is handled by the `scripts/build-os-packages/build-os-packages` script. This script runs a series of "steps". It has a default list of steps, but you can tell it to run only specific steps using `scripts/build-os-packages/build-os-packages step1 step2...`.

All functions in the script starting with `step_` can be used as a step. This means you can get a list of all available steps with: `grep -o '^step_[a-z_]*' scripts/build-os-packages/build-os-packages`.

Here is a high-level overview of the main steps (square boxes are steps):

```mermaid
flowchart TD
    src[/source code/] --> build --> pyinstaller_dir[/"pyinstaller output
    (build/ggshield)"/]
    pyinstaller_dir --> copy_files --> archive_dir[/"dir ready to be archived
    (build/ggshield-$version-$target)"/]
    archive_dir --> test["test (run functional tests on archive dir)"]
    test --> signing{Called with --sign?} -->|yes| sign
    signing -->|no| sbom
    sign --> sbom --> create_archive --> pkg[/"pkg 🍏"/]
    create_archive --> zip[/"zip 🪟"/]
    create_archive --> msi[/"msi 🪟"/]
    create_archive --> tar.gz[/"tar.gz 🐧"/]
    create_archive --> deb[/"deb 🐧"/]
    create_archive --> rpm[/"rpm 🐧"/]
    sbom --> cdx[/"cdx.json 📋"/]
```

## Version numbers

The build reads `__version__` from `ggshield/__init__.py`. A release candidate is spelled the PEP 440 way there (`1.55.0rc1`), because PyPI accepts nothing else, and that is what `ggshield --version` prints and what archive and installer names carry. Two package formats want SemVer instead, so the script derives `1.55.0-rc1` for them:

- nfpm turns it into `1.55.0~rc1` for the deb and rpm, so that the final `1.55.0` sorts above the candidate for apt and yum.
- Chocolatey only offers a `1.55.0-rc1` package to `choco install --pre`.

MSI accepts `X.Y.Z` only, so the candidate and the final release share their MSI version (see below).

## Generating the standalone executable

We use [PyInstaller](https://pyinstaller.org) to generate the standalone executable.

The `ggshield` entry point is a native (Rust) executable. It runs the commands
implemented in Rust and delegates every other command to the bundled PyInstaller
launcher (`ggshield-py`).

## Linux: glibc 2.17

The Linux packages run on glibc 2.17 (RHEL 7) or newer, although they are built in a Rocky Linux 8 container (glibc 2.28):

- `uv sync` gets `--python-platform <arch>-manylinux_2_17`, so the bundle gets manylinux2014 wheels.
- The Rust dispatcher is built with `cargo zigbuild --target <triple>.2.17`. `cargo-zigbuild` and `ziglang` come from the `standalone` dependency group.
- The `build` step fails if a file in the bundle needs a newer glibc, libstdc++ or libgcc_s than RHEL 7's. It uses `objdump`, from binutils.
- The `rhel7_package_smoke_test` job installs the rpm in CentOS 7.

On RHEL 7, the system git (1.8.3) is too old for commands that read git history or refs: they pass `--end-of-options` (git 2.24) or `ls-files --recurse-submodules` (git 2.11). Before ggshield runs git with one of these options, it reads the git version. If git is too old, the command stops with "This command needs git 2.24 or newer. Found git 1.8.3.1." This applies to `secret scan pre-push`, `repo`, `commit-range`, `ci` and `pre-receive`. `secret scan pre-commit` works, except during a merge: use `--scan-all-merge-files` there. `secret scan path` works without `--use-gitignore`. Commands that do not call git, such as `secret scan archive` and `docset`, are not affected. `machine scan` works with the satori 0.68.0 plugin. The package build does not check plugin wheels against glibc 2.17.

## Signing

MacOS and Windows archives are signed, but `build-os-packages` must be called with the `--sign` option to sign binaries because: signing requires access to secrets not available for PR from forks.

## SBOM

The `sbom` step writes a CycloneDX SBOM of the bundle to `dist/ggshield-$version-$target.cdx.json`, which the release uploads next to the packages. It runs `scripts/sbom/generate_sbom.py` after `sign`, so the file hashes it records are those of the signed files.

The script does not read `uv.lock`. PyInstaller bundles only the modules it finds imported, from every dependency group installed in the build environment, so the lockfile would list packages that are not shipped and miss some that are. Instead, the script lists what the bundle contains (the modules in the PYZ archive and the files under `_internal/`) and attributes each of them to a distribution through the RECORD files of the build environment. It also adds:

- the Python runtime, whose version it reads from the bundled `libpython`, and the SQLite, zlib and expat it embeds (`--describe-interpreter`, only valid on the interpreter PyInstaller bundled);
- every OpenSSL build found in the bundle's native files, under the component that contains it;
- the PyInstaller bootloader;
- the Rust crates linked into the dispatcher, from `cargo metadata --filter-platform`;
- native libraries no package claims, as `file` components with their SHA-256.

To check an SBOM, run `grype sbom:dist/ggshield-$version-$target.cdx.json`.

## macOS-specific information

For macOS, we produce a .pkg archive. The advantage of this file is that it can be installed by double-clicking on it or by using `sudo installer -pkg path/to/ggshield.pkg -target /`, and `ggshield` is immediately usable after install, without the need to alter `$PATH`.

### Inside the pkg

The .pkg itself installs `ggshield` files in `/opt/gitguardian/ggshield-$version` and a `ggshield` symbolic link in `/usr/local/bin/ggshield`.

### Setting up signing

When called with `--sign`, `build-os-packages` expects the following environment variables to be set:

- `$MACOS_P12_FILE`: Path to a signing certificate. You can export one from Xcode by following [Apple documentation][apple-signing-certificate].
- `$MACOS_P12_PASSWORD_FILE`: Path containing the password protecting the signing certificate. Xcode will ask for it when exporting it.
- `$MACOS_API_KEY_FILE`: Path to a JSON file holding the "App Store Connect API Key". This file is used by `rcodesign` for the notarization step. Follow [`rcodesign` documentation][rcodesign-api-key] to generate one.

Attention: these 3 files should be treated as secrets (even if `$MACOS_P12_FILE` is protected by a password).

[apple-signing-certificate]: https://help.apple.com/xcode/mac/current/#/dev154b28f09
[rcodesign-api-key]: https://gregoryszorc.com/docs/apple-codesign/0.27.0/apple_codesign_getting_started.html#obtaining-an-app-store-connect-api-key

### Signing implementation details

Although PyInstaller supports signing, it did not work at the time we tried it, so we use [rcodesign][] to do so.

`rcodesign` is a cross-platform CLI tool to sign, notarize and staple macOS binaries.

For Gatekeeper to accept the app, the executable and all the dynamic libraries must be signed, as well as the .pkg archive itself. Signing the executable and the libraries is done by the `sign` step, whereas signing the .pkg archive is done by the `create_archive` step.

The `rcodesign` invocation lives in its own script, `scripts/build-os-packages/macos-sign-file`, because the macOS wheel signs the same `ggshield` from Python (`hatch_build.py`). Both must produce the same designated requirement, or a Keychain grant given to one artifact does not apply to the other.

[rcodesign]: https://gregoryszorc.com/docs/apple-codesign/

### Checking Keychain access

`scripts/keychain-matrix/matrix.sh` checks that two signed bundles use the token in the login keychain without a Keychain dialog. It logs in with the first bundle against the local mock API of `rust/tests/mock_api.py`. It then reads the token with `api-status`, which runs in Rust, with `secret scan path`, which runs in `ggshield-py`, and with the native AI hook. It runs these commands from the first bundle, from a moved copy of it and from the second bundle. An ad-hoc signed copy of the second bundle must not show a dialog either. The script fails a case when a `SecurityAgent` process appears, and ends with a logout.

The bundles must be signed with GitGuardian's Developer ID, and the second must differ from the first. Running the script needs no signing identity:

1. Download two signed macOS archives of the same architecture: two releases from GitHub, or a release and the bundle artifact of the "Keychain matrix" workflow.
2. Unpack them and run `scripts/keychain-matrix/matrix.sh FIRST_BUNDLE_DIR SECOND_BUNDLE_DIR` in a desktop session, so that a dialog would appear.
3. Each case prints one line with the expected and the actual result, and `pass`, `fail` or `dialog`. The output of a failing case follows its line. The last line says whether the matrix passed.

The script adds an item for a local instance to your login keychain and removes it at the end.

The "Keychain matrix" workflow is started by hand from the Actions tab, on a release candidate tag. It builds the bundle of that tag, signed in the `release` environment, and runs the matrix on `macos-26` with the bundle of the latest release as the first bundle. The result is the `keychain-matrix-result` artifact. The signing secrets stay in the `release` environment, which accepts only `v*` tags and needs the approval of another `ggshield-admins` member. The CI of `gg_credential_store` covers the other cases with a self-signed certificate.

## Windows specific information

### Requirements

Building the MSI requires the [.NET SDK](https://dotnet.microsoft.com/download) and the WiX CLI tool (`dotnet tool install --global wix --version 5.0.2`).

### Signing

We use [DigiCert](https://www.digicert.com) to sign `ggshield` Windows binaries.

#### Environment variables

On Windows, `build-os-packages` expects a number of environment variables to be set:

- `$WINDOWS_CERT_FINGERPRINT`: the thumbprint of the certificate.
- `$SM_API_KEY`: DigiCert API token.
- `$SM_HOST`: the host to use for DigiCert.
- `$SM_CLIENT_CERT_FILE`: the path to the signing user authentication certificate.
- `$SM_CLIENT_CERT_PASSWORD`: the password protecting the signing user authentication certificate.
- `$PATH`: `$PATH` must contain the path to:
  - the `signtool.exe` tool, from Microsoft
  - the `smctl.exe` tool, provided by DigiCert. Its default installation path is `C:\Program Files\DigiCert\DigiCert Keylocker Tools`.

#### Installing DigiCert tools

Downloading and installing DigiCert tools can be done with `scripts/build-os-packages/install-keylocker-tools`.

Note 1: `$SM_API_KEY` must be set to a valid API token: it is required to be able to download the tools.
Note 2: `install-keylocker-tools` expects `$PATH` to already contain the installation path of `smctl.exe`.

#### Building signed binaries

Once all environment variables are set and DigiCert tools are installed, one can build signed Windows binaries using `build-os-packages --sign`.

### MSI Package

The build produces an MSI installer (`ggshield-VERSION-x86_64-pc-windows-msvc.msi`) using [WiX Toolset v5](https://wixtoolset.org/). The WiX source file is `scripts/build-os-packages/ggshield.wxs`.

- **Install location**: `C:\Program Files\GitGuardian\ggshield\`
- **PATH**: The installer adds the install location to the system `PATH`. This is removed on uninstall.
- **Upgrades**: Installing a newer version automatically removes the previous one (via `MajorUpgrade`). Same-version upgrades are allowed too, so that a final release replaces the release candidate that shares its `X.Y.Z`. This works both ways: running a candidate's MSI on a machine that has the final release installed replaces the final with the candidate, since MSI ignores everything past `X.Y.Z` when comparing versions.
- **Silent install**: `msiexec /i ggshield-X.Y.Z-x86_64-pc-windows-msvc.msi /quiet`
- **Silent uninstall**: `msiexec /x ggshield-X.Y.Z-x86_64-pc-windows-msvc.msi /quiet`
