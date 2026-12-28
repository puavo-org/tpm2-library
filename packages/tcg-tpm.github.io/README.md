# TPM 2.0 website

Eleventy builds <https://tcg-tpm.github.io/> into `dist/` and renders the
manuals with `mandoc`. Run `npm ci` and `./build.sh` from this directory.
The build requires Node.js 22 or newer and `mandoc`.

## Publishing

`make publish` publishes the release and waits for GitHub Actions to build
and deploy the site from the signed tag. Only the latest stable release can
update `tcg-tpm/tcg-tpm.github.io`. Pages serves `main` from `/`.

The workflow needs `SITE_TOKEN` with Contents read and write access to the
site repository. If the build succeeds but deployment fails, `make publish`
uses local Git access to publish the same `site` artifact automatically.

After a timeout or interruption, rerun `make publish` with the original
packages in `target/artifacts/`. It verifies the public release without
uploading the packages again.
