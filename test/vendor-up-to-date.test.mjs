/**
 * LA COPIA DEL IFRAME NO SE QUEDA ATRÁS.
 *
 * `id.dotrino.com` es estático, así que `@dotrino/vault` y `@dotrino/proxy-client` viajan
 * copiados en `vault/vendor/`. Esa copia se ha quedado vieja TRES veces (0.18, 0.24,
 * 0.34) y la última costó cara: el iframe corría un device-vault sin `vault:passwords` en
 * su mapa de permisos, así que un aparato emparejado contra la bóveda-en-pestaña nunca
 * salía del acta con esa capacidad — y la pestaña, que solo atiende a quien la tiene, no
 * le contestaba nunca. Desde fuera se veía como «nadie respondió».
 *
 * Nadie se acuerda de correr un script. Esta prueba es la que se acuerda.
 *
 * Se SALTA si el repo hermano no está al lado —no hay con qué comparar, y esto también
 * corre en CI, donde solo se clona este repo—. No es un repliegue: no da por buena la
 * copia, dice que no pudo mirarla.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import { VENDORED, siblingPath, filesOf } from '../vendor.mjs'

const here = join(dirname(fileURLToPath(import.meta.url)), '..')

// Las carpetas (`core/`) se expanden a sus archivos: es lo que de verdad se copia.
const FILES = new Map()
for (const v of VENDORED) FILES.set(v, siblingPath(v.from) ? await filesOf(v) : v.files.filter((f) => !f.endsWith('/')))

for (const v of VENDORED) {
  const src = siblingPath(v.from)
  test(`vendor: ${v.name} está al día`, { skip: src ? false : `sin ${v.repo}/ al lado` }, async () => {
    for (const f of FILES.get(v)) {
      const [fuente, copia] = await Promise.all([
        readFile(join(src, f), 'utf8'),
        readFile(join(here, v.to, f), 'utf8'),
      ])
      assert.equal(copia, fuente,
        `${v.to}/${f} no es ${v.from}/${f}. Corre \`node vendor.mjs\` y commitea la copia.`)
    }
  })

  test(`vendor: ${v.name} declara la versión que copió`, { skip: src ? false : `sin ${v.repo}/ al lado` }, async () => {
    const { version } = JSON.parse(await readFile(join(here, '..', v.pkg), 'utf8'))
    const stamp = await readFile(join(here, v.to, 'VERSION.txt'), 'utf8')
    assert.ok(stamp.includes(`${v.name}@${version}`),
      `VERSION.txt dice otra cosa que ${v.name}@${version}. Corre \`node vendor.mjs\`.`)
  })
}

/**
 * Lo que la copia importa por ruta relativa tiene que estar EN la copia. `files` es una lista a
 * mano: proxy-client 0.53.0 añadió `mailbox.js`, la lista no, y el iframe habría fallado al cargar
 * el cliente (2026-12-06). Esto no necesita el repo hermano: mira solo la copia.
 */
test('la copia trae todo lo que importa por ruta relativa', async () => {
  const { readdir } = await import('node:fs/promises')
  const { existsSync } = await import('node:fs')
  const missing = []
  for (const v of VENDORED) {
    const root = join(here, v.to)
    const walk = async (dir) => {
      for (const e of await readdir(dir, { withFileTypes: true })) {
        const p = join(dir, e.name)
        if (e.isDirectory()) { await walk(p); continue }
        if (!e.name.endsWith('.js')) continue
        const src = await readFile(p, 'utf8')
        // Solo los estáticos: los `import()` dinámicos de la copia son de Node (BlueZ, mDNS) y el
        // navegador no los carga nunca.
        for (const m of src.matchAll(/^\s*(?:import|export)\b[^'"]*?from\s*['"](\.{1,2}\/[^'"]+)['"]/gm)) {
          const target = join(dirname(p), m[1])
          if (!target.startsWith(root)) continue   // sale de la copia: lo resuelve el import map
          if (!existsSync(target)) missing.push(`${p.slice(here.length + 1)} → ${m[1]}`)
        }
      }
    }
    await walk(root)
  }
  assert.deepEqual(missing, [], 'imports relativos sin archivo en la copia: añádelos a `files` de vendor.mjs')
})

/**
 * Lo que el iframe importa por nombre tiene que estar en su import map, o el navegador
 * falla en tiempo de carga y no lo ve nadie hasta que alguien empareja. `sealing.js`
 * (proxy-client ≥ 0.13) añadió `@dotrino/identity/content` y por poco entra sin él.
 */
test('el import map resuelve todo lo que el vendor importa por nombre', async () => {
  const html = await readFile(join(here, 'vault/index.html'), 'utf8')
  const map = JSON.parse(html.match(/<script type="importmap">\s*([\s\S]*?)<\/script>/)[1]).imports

  const desnudos = new Set()
  for (const v of VENDORED) {
    for (const f of FILES.get(v)) {
      // Sin los comentarios: un tipo JSDoc (`typeof import('./ble/bluez.js')`) no se carga, y
      // los módulos solo de Node se importan por variable a propósito para no viajar aquí.
      const code = (await readFile(join(here, v.to, f), 'utf8')).replace(/\/\*[\s\S]*?\*\//g, '')
      for (const m of code.matchAll(/(?:from|import)\s*\(?\s*['"](@[^'"]+)['"]/g)) desnudos.add(m[1])
    }
  }

  for (const spec of desnudos) {
    assert.ok(map[spec], `el import map de vault/index.html no resuelve "${spec}"`)
  }
})

/**
 * TODO IMPORT RELATIVO DE LA COPIA SE COPIÓ. La lista de archivos de `vendor.mjs` es fija, y
 * proxy-client 0.28 trajo `stats.js`: la copia salió sin él y el iframe habría pedido un
 * archivo que no estaba (un 404 que el borde cachea horas). Las pruebas de «al día» solo
 * comparan los archivos de la lista, así que no lo veían.
 */
test('cada import relativo de lo vendorizado está en la copia', async () => {
  const { existsSync } = await import('node:fs')
  const faltan = []
  for (const v of VENDORED) {
    for (const f of FILES.get(v)) {
      // Sin los comentarios: un tipo JSDoc (`typeof import('./ble/bluez.js')`) no se carga, y
      // los módulos solo de Node se importan por variable a propósito para no viajar aquí.
      const code = (await readFile(join(here, v.to, f), 'utf8')).replace(/\/\*[\s\S]*?\*\//g, '')
      for (const m of code.matchAll(/(?:from|import)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/g)) {
        const dest = join(here, v.to, dirname(f), m[1])
        if (!dest.startsWith(join(here, v.to)) ) continue   // fuera de la copia: lo resuelve el import map
        if (!existsSync(dest)) faltan.push(`${v.to}/${f} → ${m[1]}`)
      }
    }
  }
  assert.deepEqual(faltan, [], 'la copia importa archivos que vendor.mjs no copia (añádelos a su lista)')
})

/**
 * LO QUE SE SIRVE NO PUEDE ESTAR IGNORADO.
 *
 * La copia de `@dotrino/opaque` trae su carpeta `build/` (el WASM dentro del JS) y el
 * `.gitignore` tenía un `build` genérico —los compilados de cualquier proyecto— que se la
 * comió sin decir nada: las pruebas pasaban (los archivos estaban en el disco), el commit
 * salió sin ellos y el iframe se desplegó pidiendo un archivo que no existía. Un 404 así lo
 * cachea el borde CUATRO HORAS, o sea que ni arreglarlo enseguida lo arregla enseguida.
 *
 * `git check-ignore` responde por el .gitignore de verdad, que es lo único que decide esto,
 * y va con `--no-index` a propósito: sin esa bandera, un archivo que YA está en el índice
 * se declara «no ignorado» aunque el patrón lo tape — así que la prueba pasaría en el repo
 * donde el problema ya se arregló y solo fallaría en uno recién clonado. Lo que se quiere
 * saber no es si este archivo entró, sino si el patrón se lo comería.
 */
test('nada de lo vendorizado está fuera de git', async () => {
  const { execFileSync } = await import('node:child_process')
  const rutas = VENDORED.flatMap((v) => FILES.get(v).map((f) => `${v.to}/${f}`))
  const ignorados = []
  for (const r of rutas) {
    try {
      execFileSync('git', ['check-ignore', '--no-index', '-q', r], { cwd: here })
      ignorados.push(r)                         // salió 0: el patrón lo tapa
    } catch (_) { /* salió 1: no lo tapa, que es lo que queremos */ }
  }
  assert.deepEqual(ignorados, [], 'el .gitignore se come archivos que el iframe SIRVE: ' + ignorados.join(', '))

  const noRastreados = execFileSync('git', ['ls-files', '--others', '--exclude-standard', ...rutas], { cwd: here, encoding: 'utf8' }).trim()
  assert.equal(noRastreados, '', 'vendorizado pero sin commitear (el deploy lo serviría en 404): ' + noRastreados)
})
