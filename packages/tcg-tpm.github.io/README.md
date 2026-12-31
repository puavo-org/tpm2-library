# TCG-TPM Rust crates website

Eleventy builds <https://tcg-tpm.github.io/> from the templates in
`src/`. It runs `mandoc` on the same [tpm2sh(1)] and [tpm2cd(1)] sources
that `make install` installs. Edit those files to change the manuals.

## Preview a change

Use Node.js 22 or later, npm and `mandoc`. From this directory, run:

```sh
npm ci
./build.sh
```

Open `dist/index.html` and follow both manual links. The build replaces
the output directory after a successful render. To use another directory,
pass its path to `./build.sh`. Do not point it at a directory containing
files you need to keep.

## Publishing

Run the following Make targets from the repository root. Building the
site locally does not publish it. Publishing a stable GitHub release
triggers [the site workflow].

### Prepare the tag

Start on `main` in a clean, non-shallow clone. Configure Git to sign tags.
Run `make release VERSION=X.Y.Z`, substituting the numeric version without
a `v` prefix. The first release must match the workspace version. Later
versions must exceed the previous release and cannot go backwards from
the workspace version.

The target checks signing, updates the workspace, lockfile and manual
headers if necessary, and runs CI without packaging. It commits a version
change when needed and creates a signed local tag. Review the commit and
tag before making them available on GitHub. The publish step verifies
that GitHub has the same tag object.

### Build the packages

Run `make package` from a clean checkout of the tagged commit. It packages
an archive of `HEAD`, not local edits. Linux and macOS hosts build the
Linux and Windows packages by default. Apple Silicon hosts also build the
macOS archive. Select a subset with, for example,
`make package PLATFORMS="linux-x64 linux-arm64"`.

| Targets | Output | Build requirements |
| --- | --- | --- |
| `linux-x64`, `linux-arm64` | Two AppImages | Docker or Apple `container` |
| `win32-x64`, `win32-arm64` | One ZIP per target | Zig and cargo-zigbuild |
| `darwin-arm64` | One tar.gz | Apple Silicon and OpenSSL 3 |

See [the packaging script] for the complete tool checks. The macOS build
uses `OPENSSL_DIR` or Homebrew's `openssl@3`. Each package in
`target/artifacts/` has a `.sha256` checksum and a `.commit` file identifying
the source commit.

### Publish the release and site

Use an authenticated GitHub CLI (`gh`) and a clean checkout of the tagged
commit. By default, `make publish` expects all five targets. When publishing
from Linux, copy the macOS archive and both companion files from the same
commit into `target/artifacts/` first.

`make publish` builds missing targets, checks the local files, then creates
or resumes a draft. It uploads missing assets and compares GitHub's asset
digests with the local files before publishing. It rejects incomplete
local sets and unexpected or mismatched release assets.

The workflow checks GitHub's tag verification, the release commit and
the workspace version. It builds the site once and saves it as the `site`
artifact. The deployment job checks that the release is still the latest
stable release before updating `main` in `tcg-tpm/tcg-tpm.github.io`.
Configure Pages to serve the root of that branch. The workflow needs
`SITE_TOKEN` with Contents read and write access to the site repository.

### Recover an interrupted publication

Keep the original packages and companion files. Rerun `make publish`
with the same version and platform selection. For a public release it
checks the existing assets instead of uploading them again.

If the workflow built the site but the deployment job failed,
`make publish` can deploy the same artifact using your local Git access
to the site repository. This requires write access. A failed build,
a cancelled workflow or a superseded release does not qualify for that
recovery path.

[tpm2sh(1)]: ../tpm2sh/man/man1/tpm2sh.1
[tpm2cd(1)]: ../tpm2cd/man/man1/tpm2cd.1
[the site workflow]: ../../.github/workflows/publish-site.yml
[the packaging script]: ../../scripts/package.sh
