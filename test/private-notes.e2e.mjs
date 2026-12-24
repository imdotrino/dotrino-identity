/**
 * LAS NOTAS PRIVADAS, EN UN NAVEGADOR DE VERDAD: el iframe entero, con su IndexedDB. No corre con
 * `npm test` (pide Playwright):  node test/private-notes.e2e.mjs <carpeta con node_modules/playwright>
 *
 * A escribe una nota sobre C con el iframe ANTERIOR (v0.146.4) y se ve salir; el mismo navegador
 * pasa al de esta copia y B vuelve a preguntar. Identidades inventadas, sin ventana y sin red:
 * todo lo que no sea este equipo se corta, y el recado entre A y B lo lleva este proceso.
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

process.env.DOTRINO_IDENTITY_SOCKET = '/nonexistent'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const { chromium } = createRequire(path.join(path.resolve(process.argv[2] || root), 'package.json'))('playwright')
const NOTE = 'NOTA-SECRETA-de-prueba'
const SECOND = 'SEGUNDA-NOTA-de-prueba'
const THIRD = 'NOTA-SOBRE-D-de-prueba'

const previous = fs.mkdtempSync(path.join(os.tmpdir(), 'identity-notes-e2e-'))
execFileSync('tar', ['-x', '-C', previous], { input: execFileSync('git', ['archive', 'v0.146.4', 'vault', 'src'], { cwd: root, maxBuffer: 1 << 28 }) })

const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.wasm': 'application/wasm', '.png': 'image/png' }
/** Sirve `dirOf()`, que puede cambiar: es «se publicó otra versión en la misma dirección». */
const serve = (dirOf) => new Promise((resolve) => {
  const server = http.createServer((req, res) => {
    const name = new URL(req.url, 'http://x').pathname
    if (name === '/app') return res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><title>app</title><body></body>')
    const file = path.join(dirOf(), name === '/' ? 'index.html' : path.normalize(name))
    if (!fs.existsSync(file)) return res.writeHead(404).end()
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' }).end(fs.readFileSync(file))
  }).listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }))
})

let live = previous
const vault = await serve(() => path.join(live, 'vault'))
const app = await serve(() => live)
let browser = null
const step = (text) => console.log('✔', text)

try {
  browser = await chromium.launch({ headless: true })
  const outside = new Set()
  const consoleLines = []

  /** Una persona: su propio navegador, con una app que usa la identidad. */
  async function person () {
    const context = await browser.newContext()
    await context.route((url) => url.hostname !== '127.0.0.1', (route) => { outside.add(new URL(route.request().url()).hostname); return route.abort() })
    const page = await context.newPage()
    page.on('console', (m) => consoleLines.push(m.text()))
    const open = async () => {
      await page.goto(app.url + '/app')
      await page.evaluate(async ([src, vaultUrl]) => {
        const { Identity } = await import(src)
        window.id = await Identity.connect({ vaultUrl, timeoutMs: 15000 })
      }, [app.url + '/src/index.js', vault.url + '/'])
    }
    await open()
    return {
      open,
      call: (method, ...args) => page.evaluate(([m, a]) => window.id[m](...a), [method, args]),
      /** Todo lo que guarda el iframe: `localStorage` y cada base de IndexedDB. */
      stored: () => page.frames().find((f) => f.url().startsWith(vault.url)).evaluate(async () => {
        const out = { local: { ...localStorage }, dbs: {} }
        const ask = (r) => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
        for (const { name } of await indexedDB.databases()) {
          const db = await ask(indexedDB.open(name))
          for (const st of db.objectStoreNames) out.dbs[`${name}/${st}`] = await ask(db.transaction(st).objectStore(st).getAll())
          db.close()
        }
        return JSON.stringify(out)
      }),
      close: () => context.close()
    }
  }

  /** `from` pregunta por `subject` y `to` contesta como messenger, chat y los bots. */
  async function ask (from, to, subject) {
    const wire = JSON.stringify({ type: 'RATING_REPLY', subject, ...await to.call('getRatingsForSubject', subject) })
    const { mine, endorsements } = JSON.parse(wire)
    const r = await from.call('mergeEndorsements', subject, [mine, ...endorsements].filter(Boolean))
    return { wire, ...r }
  }
  const newKey = async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const { crv, kty, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey)
    return JSON.stringify({ crv, kty, x, y })
  }

  const C = await newKey(); const D = await newKey()
  const a = await person(); const b = await person()

  await a.call('setRating', C, 4, NOTE)
  const before = await ask(b, a, C)
  assert.ok(before.wire.includes(NOTE) && (await b.stored()).includes(NOTE))
  step('con la v0.146.4 la nota sale en la respuesta y B la guarda (el fallo, visto)')

  live = root
  await a.open(); await b.open()
  assert.ok(!(await b.stored()).includes(NOTE))
  step('al pasar a esta copia, la nota ajena desaparece de lo que guarda B')

  const after = await ask(b, a, C)
  assert.ok(!after.wire.includes(NOTE)); assert.equal(JSON.parse(after.wire).mine.rating, 4)
  assert.equal(after.merged, 1)
  assert.ok(!(await b.stored()).includes(NOTE))
  assert.equal((await a.call('getPeer', C)).notes, NOTE)
  step('la nota antigua de A ya no sale, su calificación sí y B la acepta; A sigue viendo su nota')

  await a.call('setRating', C, 5, SECOND)
  const again = await ask(b, a, C)
  assert.ok(!again.wire.includes(SECOND) && !(await b.stored()).includes(SECOND))
  assert.equal(JSON.parse(again.wire).mine.rating, 5)
  assert.equal((await a.call('getPeer', C)).notes, SECOND)
  assert.equal((await b.call('getPeer', C)).endorsements[0].rating, 5)
  step('una nota nueva tampoco sale ni la guarda B')

  await a.call('setRating', D, 0, THIRD)
  const only = await ask(b, a, D)
  assert.equal(JSON.parse(only.wire).mine, null)
  assert.ok(!only.wire.includes(THIRD) && !(await b.stored()).includes(THIRD))
  assert.equal((await a.call('getPeer', D)).notes, THIRD)
  step('solo una nota: no hay calificación que repartir')

  await a.open()
  assert.equal((await a.call('getPeer', C)).notes, SECOND)
  await a.call('setPeerNotes', C, '')
  await a.open()
  assert.equal((await a.call('getPeer', C)).notes, '')
  step('las notas siguen tras recargar, y se pueden borrar')

  for (const n of [NOTE, SECOND, THIRD]) assert.ok(!consoleLines.some((l) => l.includes(n)))
  step(`ninguna nota en la consola; peticiones a fuera (cortadas): ${[...outside].join(', ') || 'ninguna'}`)
} finally {
  await browser?.close()
  vault.server.close(); app.server.close()
  fs.rmSync(previous, { recursive: true, force: true })
}
