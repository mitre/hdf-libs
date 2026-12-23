#!/usr/bin/env node
// Counts inline source-format input literals in converter test suites, so the
// effect of moving a suite onto a builder is a number rather than an
// impression. See dev-docs/adr-0025-converter-test-input-builders.md.
//
// The count is a heuristic: an XML declaration, or a template or raw literal
// that opens a JSON object. It names what it measures and nothing more.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(import.meta.dirname, '..', 'hdf-converters', 'converters');

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else if (name.endsWith('_test.go') || name.endsWith('.test.ts')) out.push(path);
  }
  return out;
}

function countLiterals(text) {
  const xml = text.match(/<\?xml version/g)?.length ?? 0;
  const json =
    (text.match(/`\s*\{\s*"/g)?.length ?? 0) +
    (text.match(/JSON\.stringify\(\s*\{/g)?.length ?? 0);
  return { xml, json };
}

const perConverter = new Map();
for (const file of walk(ROOT)) {
  const converter = file.slice(ROOT.length + 1).split('/')[0];
  const { xml, json } = countLiterals(readFileSync(file, 'utf-8'));
  if (xml + json === 0) continue;
  const row = perConverter.get(converter) ?? { xml: 0, json: 0 };
  row.xml += xml;
  row.json += json;
  perConverter.set(converter, row);
}

const only = process.argv[2];
const rows = [...perConverter.entries()]
  .filter(([name]) => !only || name === only)
  .sort((a, b) => b[1].xml + b[1].json - (a[1].xml + a[1].json));

let total = 0;
for (const [name, { xml, json }] of rows) {
  total += xml + json;
  console.log(`${String(xml + json).padStart(5)}  ${name}  (xml ${xml}, json ${json})`);
}
console.log(`${String(total).padStart(5)}  TOTAL across ${rows.length} converter(s)`);
