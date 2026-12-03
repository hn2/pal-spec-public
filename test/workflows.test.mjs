import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('../.github/workflows/', import.meta.url));

function runnerLabels(text) {
  return [...text.matchAll(/^\s*runs-on:\s*(.+?)\s*$/gm)].map((m) => m[1]);
}

test('runnerLabels extracts every runs-on value', () => {
  assert.deepEqual(runnerLabels('jobs:\n  a:\n    runs-on: ubuntu-latest\n  b:\n    runs-on: [self-hosted, linux]\n'), ['ubuntu-latest', '[self-hosted, linux]']);
});

test('workflows_use_hosted_runners_only', () => {
  const files = readdirSync(dir).filter((f) => /\.ya?ml$/.test(f));
  assert.ok(files.length > 0);
  for (const f of files) {
    const labels = runnerLabels(readFileSync(join(dir, f), 'utf8'));
    assert.ok(labels.length > 0, `${f}: no runs-on`);
    for (const l of labels) assert.equal(l, 'ubuntu-latest', `${f}: runs-on must be ubuntu-latest, got ${l}`);
  }
});
