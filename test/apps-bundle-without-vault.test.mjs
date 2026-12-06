/**
 * LO QUE EMPAQUETA UNA APP NO NOMBRA `@dotrino/vault`.
 *
 * Las apps empaquetan `@dotrino/identity` (y, por `capabilities.js`, `vault/core.js`) sin tener
 * `@dotrino/vault` instalado, y no deben tenerlo: arrastraría el OPAQUE en WASM a todas. Un
 * `import('@dotrino/vault/…')` escrito tal cual hace que Vite o esbuild intenten resolverlo al
 * construir, y el build de la app se cae aunque esa línea solo corra en el iframe. Se escribe con
 * la variable `PILAR_VAULT` (ver core.js).
 *
 * Pasó el 2026-12-06: identity 0.142.0 metió `import('@dotrino/vault/drawer')` en core.js y el
 * build del messenger (y el SEA de vaultd 0.200.0) se cayó.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
// La que no empaqueta una app: la de Node.
const NOT_FOR_APPS = new Set(['./node'])

test('ninguna entrada de las apps nombra @dotrino/vault en un import', () => {
  const offenders = []
  const seen = new Set()
  const walk = (f) => {
    if (seen.has(f)) return
    seen.add(f)
    const src = readFileSync(f, 'utf8')
    for (const m of src.matchAll(/(?:from\s*|import\s*\(\s*)['"](@dotrino\/vault(?:\/[^'"]*)?)['"]/g)) offenders.push(`${f.slice(root.length + 1)}: ${m[1]}`)
    for (const m of src.matchAll(/^\s*(?:import|export)\b[^'"]*?from\s*['"](\.{1,2}\/[^'"]+)['"]/gm)) {
      const t = join(dirname(f), m[1])
      if (existsSync(t)) walk(t)
    }
  }
  for (const [k, v] of Object.entries(pkg.exports)) {
    if (NOT_FOR_APPS.has(k)) continue
    walk(join(root, typeof v === 'string' ? v : (v.import || v.default)))
  }
  assert.deepEqual(offenders, [], 'escríbelo con la variable PILAR_VAULT (vault/core.js)')
})
