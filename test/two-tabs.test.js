/**
 * DOS PESTAÑAS, UNA LIBRETA (2026-12-25). Cada app abre su propio iframe de identidad, y todos
 * guardan la libreta en el mismo sitio. Hasta la 0.147.0 cada uno escribía SU copia entera: con el
 * messenger abierto, lo que añadía Trueque desaparecía en cuanto el messenger apuntaba algo.
 *
 * Aquí cada pestaña es el núcleo de verdad con su propia copia de `peerStore.js`, sobre un mismo
 * IndexedDB. Todas las identidades son inventadas.
 */
import 'fake-indexeddb/auto'
import test, { beforeEach, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

process.env.DOTRINO_IDENTITY_SOCKET = '/nonexistent'
globalThis.localStorage = { getItem: () => null, setItem () {}, removeItem () {} }

const { createIdentityCore } = await import('../vault/core.js')
const { Identity } = await import('../src/node.js')

let disk = new Map()
let made = 0
/** Las pestañas abiertas: se cierran entre pruebas, o borrar el IndexedDB espera por ellas. */
let open = []

beforeEach(async () => {
  disk = new Map()
  for (const store of open) store._resetForTest()
  open = []
  await new Promise((resolve) => { const r = indexedDB.deleteDatabase('cc-identity'); r.onsuccess = r.onerror = r.onblocked = () => resolve() })
})

after(() => { for (const store of open) store._resetForTest() })

/** Una pestaña: su módulo, su memoria. El disco (kv e IndexedDB) es el de todas. */
async function openTab () {
  const store = await import(`../vault/peerStore.js?tab=${++made}`)
  open.push(store)
  let sync = null
  const core = await createIdentityCore({
    kv: { getItem: (k) => disk.get(k) ?? null, setItem: (k, v) => { disk.set(k, String(v)) }, removeItem: (k) => { disk.delete(k) } },
    peers: store,
    makeSync: (cfg) => { sync = cfg; return { markDirty () {}, onStatus () { return () => {} }, getStatus: () => ({}), isUnlocked: () => false, lock () {} } }
  })
  await store.flushPeers()
  return {
    store,
    sync,
    /** Lo que hace el iframe: atender y contestar con lo guardado ya en el disco. */
    async call (method, params = {}) { const r = await core.handlers[method](params); await store.flushPeers(); return r },
    close () { store._resetForTest() }
  }
}

async function person () {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const { crv, kty, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const publickey = JSON.stringify({ crv, kty, x, y })
  return {
    publickey,
    async rate (subject, rating, issuedAt = Date.now()) {
      const canonical = JSON.stringify({ issuedAt, notes: '', ratedBy: publickey, rating, subject })
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(canonical))
      return { subject, rating, notes: '', ratedBy: publickey, issuedAt, signature: Buffer.from(sig).toString('base64') }
    }
  }
}

/** Lo que ve quien abre la app después: lo que de verdad quedó guardado. */
async function saved () {
  const tab = await openTab()
  const list = await tab.call('listPeers')
  tab.close()
  return Object.fromEntries(list.map((p) => [p.publickey, p]))
}

test('lo que añade una pestaña sigue ahí cuando otra, abierta antes, guarda algo', async () => {
  const messenger = await openTab(); const trueque = await openTab()
  await messenger.call('addContact', { publickey: 'friend', nickname: 'Ana' })
  await trueque.call('addContact', { publickey: 'seller', nickname: 'Vera' })
  await messenger.call('updateContact', { publickey: 'friend', patch: { lastToken: 't1' } })
  const book = await saved()
  assert.equal(book.seller?.isContact, true, 'el vendedor no desaparece')
  assert.equal(book.friend?.lastToken, 't1')
})

test('la otra pestaña ve al contacto nuevo en cuanto pregunta', async () => {
  const messenger = await openTab(); const trueque = await openTab()
  await trueque.call('addContact', { publickey: 'seller', nickname: 'Vera' })
  assert.deepEqual((await messenger.call('listContacts')).map((p) => p.publickey), ['seller'])
  assert.equal((await messenger.call('getPeer', { publickey: 'seller' })).nickname, 'Vera')
})

test('guardar a la vez, muchas veces, no pierde nada de ninguna', async () => {
  const tabs = [await openTab(), await openTab(), await openTab()]
  await Promise.all(tabs.flatMap((tab, t) => Array.from({ length: 20 }, (_, i) => tab.call('addContact', { publickey: `p${t}-${i}`, nickname: 'x' }))))
  assert.equal(Object.values(await saved()).filter((p) => p.isContact).length, 60)
})

test('dos cambios distintos en la MISMA ficha se quedan los dos', async () => {
  const a = await openTab(); const b = await openTab()
  await a.call('addContact', { publickey: 'pk', nickname: 'Ana' })
  await b.call('listPeers')
  await Promise.all([
    a.call('setBlocked', { publickey: 'pk', blocked: true }),
    b.call('setPeerNotes', { publickey: 'pk', notes: 'privada' }),
    a.call('setRating', { publickey: 'pk', rating: 4 }),
    b.call('updateContact', { publickey: 'pk', patch: { lastToken: 't' } })
  ])
  const { pk } = await saved()
  assert.deepEqual([pk.nickname, pk.blocked, pk.notes, pk.myRating.rating, pk.rating, pk.lastToken, pk.isContact], ['Ana', true, 'privada', 4, 4, 't', true])
})

test('las opiniones que recibe cada pestaña se juntan', async () => {
  const a = await openTab(); const b = await openTab()
  const [subject, r1, r2] = [await person(), await person(), await person()]
  const [e1, e2] = [await r1.rate(subject.publickey, 2), await r2.rate(subject.publickey, 5)]
  await Promise.all([
    a.call('mergeEndorsements', { subject: subject.publickey, endorsements: [e1] }),
    b.call('mergeEndorsements', { subject: subject.publickey, endorsements: [e2] })
  ])
  assert.deepEqual((await saved())[subject.publickey].endorsements.map((e) => e.rating).sort(), [2, 5])
})

// ----- borrar a propósito -----

test('quitar un contacto en una pestaña vale para todas, y no vuelve cuando otra guarda', async () => {
  const a = await openTab(); const b = await openTab()
  await a.call('addContact', { publickey: 'pk', nickname: 'Ana' })
  await b.call('listPeers')
  await a.call('removeContact', { publickey: 'pk' })
  await b.call('addContact', { publickey: 'other' })
  await b.call('updateContact', { publickey: 'pk', patch: { lastToken: 't' } })
  assert.deepEqual((await b.call('listContacts')).map((p) => p.publickey), ['other'])
  assert.ok(!(await saved()).pk.isContact)
})

test('se puede quitar un contacto que añadió OTRA pestaña y esta aún no había visto', async () => {
  const a = await openTab(); const b = await openTab()
  await a.call('addContact', { publickey: 'pk', nickname: 'Ana' })
  assert.ok(await b.call('removeContact', { publickey: 'pk' }))
  assert.ok(!(await saved()).pk.isContact)
})

test('olvidar a alguien lo borra del todo, también si otra pestaña lo tenía', async () => {
  const a = await openTab(); const b = await openTab()
  await a.call('addContact', { publickey: 'pk', nickname: 'Ana' })
  await b.call('listPeers')
  await a.call('forgetPeer', { publickey: 'pk' })
  await b.call('addContact', { publickey: 'other' })
  assert.deepEqual(Object.keys(await saved()), ['other'])
})

test('volver a añadir a quien se quitó en otra pestaña lo trae de vuelta', async () => {
  const a = await openTab(); const b = await openTab()
  await a.call('addContact', { publickey: 'pk', nickname: 'Ana' })
  await b.call('listPeers')
  await a.call('removeContact', { publickey: 'pk' })
  await b.call('addContact', { publickey: 'pk' })
  assert.equal((await saved()).pk.isContact, true)
})

// ----- fundir con otro aparato mientras se usa la libreta -----

test('lo que se añade mientras se funde con otro aparato no se pierde, ni vuelve lo que se quita', async () => {
  const a = await openTab(); const b = await openTab()
  await a.call('addContact', { publickey: 'gone' }); await a.call('addContact', { publickey: 'kept', nickname: 'antes' })
  const local = await a.sync.exportLocal()
  const { merged } = await a.sync.mergeFn(local, { peers: { remote: { publickey: 'remote', isContact: true, lastSeen: 1 }, kept: { publickey: 'kept', contactNotes: 'de lejos', isContact: true, lastSeen: Date.now() + 5000 } } })
  await a.call('addContact', { publickey: 'same-tab' })
  await a.call('removeContact', { publickey: 'gone' })
  await b.call('addContact', { publickey: 'other-tab' })
  await b.call('updateContact', { publickey: 'kept', patch: { nickname: 'después' } })
  await a.sync.applyMerged(merged)
  await a.store.flushPeers()
  const book = await saved()
  assert.deepEqual(Object.values(book).filter((p) => p.isContact).map((p) => p.publickey).sort(), ['kept', 'other-tab', 'remote', 'same-tab'])
  assert.deepEqual([book.kept.nickname, book.kept.contactNotes], ['después', 'de lejos'])
})

// ----- la nota privada sigue sin salir -----

test('una pestaña con el iframe anterior abierta no hace salir la nota que reescribe', async () => {
  const a = await openTab()
  const c = await person()
  await a.call('setRating', { publickey: c.publickey, rating: 4 })
  const pid = disk.get([...disk.keys()].find((k) => k.endsWith('current')))
  // Lo que escribe la 0.146.4: la libreta entera, con la nota dentro del sobre firmado.
  await new Promise((resolve, reject) => {
    const open = indexedDB.open('cc-identity', 1)
    open.onsuccess = () => {
      const tx = open.result.transaction('kv', 'readwrite')
      const st = tx.objectStore('kv'); const key = `peers.${pid}.v1`
      st.get(key).onsuccess = (ev) => { const book = ev.target.result; const r = book[c.publickey].myRating; r.notes = 'NOTA-SECRETA'; r.issuedAt += 10; st.put(book, key) }
      tx.oncomplete = () => { open.result.close(); resolve() }; tx.onerror = () => reject(tx.error)
    }
  })
  const answer = await a.call('getRatingsForSubject', { subject: c.publickey })
  assert.ok(!JSON.stringify(answer).includes('NOTA-SECRETA'))
  assert.equal(answer.mine.rating, 4)
  const rec = (await saved())[c.publickey]
  assert.equal(rec.notes, 'NOTA-SECRETA', 'la nota se conserva en la ficha')
  assert.equal(rec.myRating.notes, '')
})

// ----- otros almacenes -----

test('un guardado que falla no se pierde: entra con el siguiente', async () => {
  const a = await openTab()
  const real = IDBObjectStore.prototype.put
  const warn = console.warn; const said = []
  console.warn = (...x) => said.push(x.join(' '))
  IDBObjectStore.prototype.put = () => { throw new Error('disco lleno') }
  try { await a.call('addContact', { publickey: 'pk1' }) } finally { IDBObjectStore.prototype.put = real; console.warn = warn }
  assert.ok(said.some((s) => s.includes('disco lleno')), 'se dice')
  await a.call('addContact', { publickey: 'pk2' })
  assert.deepEqual(Object.keys(await saved()).sort(), ['pk1', 'pk2'])
})

test('Node: dos identidades abiertas sobre la misma carpeta tampoco se pisan', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'identity-two-'))
  const a = await Identity.connect({ dir }); const b = await Identity.connect({ dir })
  await a.addContact({ publickey: 'pk1' }); await b.addContact({ publickey: 'pk2' }); await a.addContact({ publickey: 'pk3' })
  await b.removeContact('pk1')
  const c = await Identity.connect({ dir })
  assert.deepEqual((await c.listContacts()).map((p) => p.publickey).sort(), ['pk2', 'pk3'])
  assert.deepEqual((await a.listContacts()).map((p) => p.publickey).sort(), ['pk2', 'pk3'])
  for (const x of [a, b, c]) x.destroy()
  fs.rmSync(dir, { recursive: true, force: true })
})
