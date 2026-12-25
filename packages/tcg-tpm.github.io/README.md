# TPM 2.0 website

This package builds the static source for <https://tcg-tpm.github.io/>. With
`mandoc` on `PATH`, build the site into `dist/`:

```sh
./packages/tcg-tpm.github.io/build.sh
python3 -m http.server 8000 --bind 127.0.0.1 \
  -d packages/tcg-tpm.github.io/dist
```

The build copies the homepage, stylesheet and architecture diagram, then
renders the manuals in `packages/tpm2sh/man/man1/tpm2sh.1` and
`packages/tpm2cd/man/man1/tpm2cd.1`. The site uses local assets only; links to
the source repository and releases need a connection.

## Update the diagram

Edit `architecture.mmd` and regenerate the SVG with Mermaid CLI:

```sh
mmdc --no-font-embed --backgroundColor transparent \
  -i packages/tcg-tpm.github.io/architecture.mmd \
  -o packages/tcg-tpm.github.io/architecture.svg
```

If Mermaid CLI is configured to use an existing browser through a Puppeteer
configuration file, pass `-p /path/to/browser.json`. Update the image's alt
text in `index.html` when the relationships change. Browsers rendering the
website do not need Mermaid CLI.

## Publish

`.github/workflows/publish-site.yml` builds this package after a stable release
is published and updates `tcg-tpm/tcg-tpm.github.io` from the result. Set the
source repository's `SITE_TOKEN` secret to a token that can push to that
repository. The Pages repository deploys `main` from `/`; `.nojekyll` disables
Jekyll. No local Pages checkout is needed.

After the TPM source repository moves, replace the `puavo-org/tpm2-library`
URLs with `tcg-tpm/tpm2` in `index.html` and `build.sh`. Verify the paths and
rebuild the site so the manual links also move.
