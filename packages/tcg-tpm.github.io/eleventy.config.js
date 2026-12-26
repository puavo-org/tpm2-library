// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 Jarkko Sakkinen

import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import manuals from './src/_data/manuals.js';

const site = import.meta.dirname;
const root = resolve(site, '../..');
const repo = 'https://github.com/puavo-org/tpm2-library';

function manualSource(name) {
  return resolve(root, 'packages', name, 'man', 'man1', `${name}.1`);
}

function renderManual(name) {
  const html = execFileSync(process.env.MANDOC || 'mandoc', [
    `-Ios=TCG TPM`,
    '-Thtml',
    '-Ofragment',
    '-Werror,stop',
    manualSource(name),
  ], { encoding: 'utf8' });
  return html
    // The page layout already provides a <main> landmark.
    .replace(/<main class="manual-text">(.*?)<\/main>/s, '<div class="manual-text">$1</div>')
    // The newlines in <pre> already supply these line breaks.
    .replace(/<pre>.*?<\/pre>/gs, block => block.replaceAll('\n<br/>\n', '\n'));
}

export default function (config) {
  config.addGlobalData('repo', repo);
  config.addShortcode('manpage', renderManual);
  config.addPassthroughCopy('src/styles.css');
  config.addPassthroughCopy({ 'src/.nojekyll': '.nojekyll' });

  for (const { name } of manuals) {
    config.addWatchTarget(manualSource(name));
  }

  return {
    dir: { input: 'src', output: 'dist' },
  };
}
