# TPM 2.0 website

This package builds <https://tcg-tpm.github.io/> with Eleventy from the
sources in `src/`. The homepage, architecture diagram, stylesheet and `mandoc`
rendered manuals share one layout and are written to `dist/`.

```sh
npm ci
./packages/tcg-tpm.github.io/build.sh
python3 -m http.server 8000 --bind 127.0.0.1 \
  -d packages/tcg-tpm.github.io/dist
```

The site uses local assets only and the system font stack. No web fonts are
loaded. Links to the source repository and releases need a connection.

Edit the architecture diagram directly in `src/_includes/diagram.njk`. The
inline SVG is part of the generated page and needs no build-time image tool.

`.github/workflows/publish-site.yml` installs the site dependencies before
building, then replaces `tcg-tpm/tcg-tpm.github.io` with `dist/`. The Pages
repository deploys `main` from `/`; `.nojekyll` disables Jekyll.
