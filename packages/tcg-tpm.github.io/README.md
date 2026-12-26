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

`.github/workflows/publish-site.yml` installs the site dependencies before
building, then replaces `tcg-tpm/tcg-tpm.github.io` with `dist/`. The Pages
repository deploys `main` from `/`; `.nojekyll` disables Jekyll.
