/**
 * DOS APPS ABIERTAS, UNA LIBRETA, EN UN NAVEGADOR DE VERDAD: dos páginas de orígenes distintos,
 * cada una con su iframe de identidad. No corre con `npm test` (pide Playwright):
 *   node test/two-tabs.e2e.mjs <carpeta con node_modules/playwright> [ref de git del iframe]
 * Con un ref (`v0.147.0`) prueba el iframe de esa versión. Contactos inventados, sin ventana y sin red.
 */
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const { chromium } = createRequire(path.join(path.resolve(process.argv[2] || root), 'package.json'))('playwright')
const ref = process.argv[3]
let live = root
if (ref) {
  live = fs.mkdtempSync(path.join(os.tmpdir(), 'identity-two-tabs-'))
  execFileSync('tar', ['-x', '-C', live], { input: execFileSync('git', ['archive', ref, 'vault', 'src'], { cwd: root, maxBuffer: 1 << 28 }) })
}

const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.wasm': 'application/wasm', '.png': 'image/png' }
const serve = (dir) => new Promise((resolve) => {
  const server = http.createServer((req, res) => {
    const name = new URL(req.url, 'http://x').pathname
    if (name === '/app') return res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><title>app</title><body></body>')
    const file = path.join(dir, name === '/' ? 'index.html' : path.normalize(name))
    if (!fs.existsSync(file)) return res.writeHead(404).end()
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' }).end(fs.readFileSync(file))
  }).listen(0, '127.0.0.1', () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` }))
})
const vault = await serve(path.join(live, 'vault'))
const apps = [await serve(live), await serve(live)]
let browser = null
let failed = 0
const check = (what, got, want) => {
  try { assert.deepEqual(got, want); console.log('✔', what) } catch { failed++; console.log('✖', what, '— hay', JSON.stringify(got), 'y se esperaba', JSON.stringify(want)) }
}
try {
  browser = await chromium.launch({ headless: true })
  const context = await browser.newContext()
  await context.route((url) => url.hostname !== '127.0.0.1', (route) => route.abort())
  const open = async (app) => {
    const page = await context.newPage()
    await page.goto(app.url + '/app')
    await page.evaluate(async ([src, vaultUrl]) => {
      const { Identity } = await import(src)
      window.id = await Identity.connect({ vaultUrl, timeoutMs: 15000 })
    }, [app.url + '/src/index.js', vault.url + '/'])
    const call = (method, ...args) => page.evaluate(([m, a]) => window.id[m](...a), [method, args])
    return { page, call, contacts: async () => (await call('listContacts')).map((p) => p.publickey).sort() }
  }
  const messenger = await open(apps[0]); const trueque = await open(apps[1])

  await messenger.call('addContact', { publickey: 'friend', nickname: 'Ana' })
  await trueque.call('addContact', { publickey: 'seller', nickname: 'Vera' })
  check('Messenger ve al vendedor que añadió Trueque', await messenger.contacts(), ['friend', 'seller'])
  await messenger.call('updateContact', 'friend', { lastToken: 't' })
  check('y sigue guardado cuando Messenger apunta algo', await (await open(apps[1])).contacts(), ['friend', 'seller'])

  await Promise.all([messenger, trueque].flatMap((tab, t) => Array.from({ length: 25 }, (_, i) => tab.call('addContact', { publickey: `p${t}-${i}` }))))
  check('50 altas a la vez desde las dos: están todas', (await (await open(apps[1])).contacts()).length, 52)

  await messenger.call('removeContact', 'seller')
  await trueque.call('addContact', { publickey: 'other' })
  const later = await (await open(apps[0])).contacts()
  check('quitar un contacto a propósito se queda', [later.includes('seller'), later.includes('other')], [false, true])

  // Añadir y cerrar la página en cuanto contesta.
  const brief = await open(apps[1])
  await brief.call('addContact', { publickey: 'last' }); await brief.page.close()
  check('lo añadido justo antes de cerrar está', (await messenger.contacts()).includes('last'), true)
} finally {
  await browser?.close()
  for (const s of [vault, ...apps]) s.server.close()
  if (ref) fs.rmSync(live, { recursive: true, force: true })
}
process.exit(failed ? 1 : 0)
