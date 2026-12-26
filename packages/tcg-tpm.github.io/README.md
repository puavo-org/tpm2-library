# TPM 2.0 website

Eleventy builds <https://tcg-tpm.github.io/> into `dist/`, using `mandoc` to
render the tools' man pages. Edit `src/index.njk` to change the homepage.
The site uses a local stylesheet and system fonts.

Preview locally with Node.js 22 or newer, npm, `mandoc`, and Python 3.
From the repository root:

```sh
cd packages/tcg-tpm.github.io
npm ci
./build.sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory dist
```

Open <http://127.0.0.1:8000/>.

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
