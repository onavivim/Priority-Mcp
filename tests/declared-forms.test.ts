import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { declaredForms } from '../src/authz/entities.js';

function files(dir: string): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) found.push(...files(path));
    else if (name.endsWith('.ts')) found.push(path);
  }
  return found;
}

function strip(source: string) {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

/** Form and subform names a tool actually sends to Priority. */
function calledForms(source: string): string[] {
  const names = new Set<string>();
  const patterns = [
    /\.expand\(\s*['"]([A-Z][A-Z0-9_]+)/g,
    /expand:\s*\[\s*['"]([A-Z][A-Z0-9_]+)['"]/g,
    /\bclient\.list(?:<[^>(]+>)?\(\s*['"]([A-Z][A-Z0-9_]+)['"]/g,
    /\bclient\.get(?:<[^>(]+>)?\(\s*['"]([A-Z][A-Z0-9_]+)['"]/g,
    /\bclient\.addLine(?:<[^>(]+>)?\(\s*['"]([A-Z][A-Z0-9_]+)['"]/g,
    /['"]([A-Z][A-Z0-9_]{0,48}_SUBFORM)['"]/g,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) {
      const name = match[1];
      if (!name || name.includes('NO_SUBFORM')) continue;
      names.add(name);
    }
  }
  return [...names];
}

describe('declared forms cover every Priority call', () => {
  it('fails when a tool reads or writes a form it does not declare', () => {
    const declared = declaredForms();
    const missing: string[] = [];
    const roots = ['src/tools', 'src/services', 'src/lib'].map((dir) => join(process.cwd(), dir));
    for (const root of roots) {
      for (const file of files(root)) {
        if (file.includes(`${join('src', 'authz')}`)) continue;
        for (const form of calledForms(strip(readFileSync(file, 'utf8')))) {
          if (!declared.has(form)) missing.push(`${file.slice(process.cwd().length + 1)} ${form}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });
});
