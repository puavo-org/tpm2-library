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

`make publish` makes the release public. GitHub Actions builds the site from
its signed tag. Only the latest stable release updates the site. The workflow
needs `SITE_TOKEN` with Contents read and write access to the Pages repository,
`tcg-tpm/tcg-tpm.github.io`. Pages serves `main` from `/`.

If the build succeeded but deployment failed, rerun `make publish` with the
original packages in `target/artifacts/`. It verifies the public release and
uses local Git access to publish the saved `site` artifact. It does not
change the release or upload packages again.
