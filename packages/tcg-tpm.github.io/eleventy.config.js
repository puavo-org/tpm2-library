// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const site = import.meta.dirname;
const root = resolve(site, '../..');
const repo = 'https://github.com/puavo-org/tpm2-library';

const version = readFileSync(resolve(root, 'Cargo.toml'), 'utf8')
  .match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1] ?? 'main';

function renderManual(name) {
  const source = resolve(root, 'packages', name, 'man', 'man1', `${name}.1`);
  const html = execFileSync(process.env.MANDOC || 'mandoc', [
    `-Ios=TCG TPM`,
    '-Thtml',
    '-Ofragment',
    '-Werror,stop',
    source,
  ], { encoding: 'utf8' });
  return html.replace(/<pre>.*?<\/pre>/gs, block => block.replaceAll('\n<br/>\n', '\n'));
}

export default function (config) {
  config.addGlobalData('repo', repo);
  config.addGlobalData('version', version);
  config.addShortcode('manpage', renderManual);
  config.addPassthroughCopy('src/styles.css');
  config.addPassthroughCopy({ 'src/.nojekyll': '.nojekyll' });

  for (const name of ['tpm2sh', 'tpm2cd']) {
    config.addWatchTarget(resolve(root, 'packages', name, 'man', 'man1', `${name}.1`));
  }

  return {
    dir: { input: 'src', output: 'dist' },
    markdownTemplateEngine: 'njk',
  };
}
