/**
 * LAS NOTAS PRIVADAS NO SALEN (2026-12-24). La tarjeta dice «solo para ti», y hasta la 0.146.4 la
 * nota iba dentro de la calificación firmada, que se entrega a quien pregunta y ese la reenviaba.
 *
 * Todas las identidades son inventadas.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'

process.env.DOTRINO_IDENTITY_SOCKET = '/nonexistent'

const here = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const { createIdentityCore } = await import('../vault/core.js')
const { Identity } = await import('../src/node.js')

const NOTE = 'NOTA-SECRETA-de-prueba'
const OTHER_NOTE = 'NOTA-DE-OTRO-de-prueba'
const clone = (x) => JSON.parse(JSON.stringify(x))
const tmp = (name) => fs.mkdtempSync(path.join(os.tmpdir(), `identity-notes-${name}-`))

async function until (check, what) {
  for (let i = 0; i < 200; i++) { if (check()) return; await new Promise((resolve) => setTimeout(resolve, 10)) }
  assert.fail('no llegó a pasar: ' + what)
}

/** Una llave inventada que firma como la 0.146.4: con la nota dentro de lo firmado. */
async function stranger () {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const { crv, kty, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const publickey = JSON.stringify({ crv, kty, x, y })
  return {
    publickey,
    async rate (subject, rating, notes, issuedAt = Date.now()) {
      const signed = typeof notes === 'string' ? notes : ''
      const canonical = JSON.stringify({ issuedAt, notes: signed, ratedBy: publickey, rating, subject })
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, new TextEncoder().encode(canonical))
      return { subject, rating, notes, ratedBy: publickey, issuedAt, signature: Buffer.from(sig).toString('base64') }
    }
  }
}

/** Un aparato en memoria. `store` es su disco: abrir otra vez con el mismo es reiniciarlo. */
async function device ({ store = { kv: {}, book: {} }, keyLock = null, create = createIdentityCore } = {}) {
  let cfg = null
  const core = await create({
    kv: {
      getItem: (k) => (k in store.kv ? store.kv[k] : null),
      setItem: (k, v) => { store.kv[k] = String(v) },
      removeItem: (k) => { delete store.kv[k] }
    },
    keyLock,
    peers: {
      setProfile () {},
      adoptLegacy () {},
      async initPeerStorage () { return store.book },
      loadPeers: () => store.book,
      savePeers: (next) => { store.book = next },
      setPeersDirect: (next) => { store.book = next },
      upsertPeer: (publickey, patch) => {
        store.book[publickey] = { firstSeen: Date.now(), ...store.book[publickey], ...patch, publickey, lastSeen: Date.now() }
        return store.book[publickey]
      },
      onDirty () {}
    },
    makeSync: (c) => {
      cfg = c
      return { markDirty () {}, onStatus () { return () => {} }, getStatus: () => ({}), isUnlocked: () => false, lock () {} }
    }
  })
  return {
    store,
    core,
    h: core.handlers,
    me: core.me.publickey,
    /** Funde lo que tiene otro aparato de la misma persona, por el camino de la sincronización. */
    async receive (peers) {
      const { merged } = await cfg.mergeFn({ me: null, peers: store.book }, { me: null, peers: clone(peers) })
      await cfg.applyMerged(merged)
    }
  }
}

const saw = (x, note) => JSON.stringify(x).includes(note)

// ----- nota nueva -----

test('nota nueva: se queda en la ficha y no va en lo firmado ni en lo que se contesta', async () => {
  const a = await device(); const c = await stranger()
  const rec = await a.h.setRating({ publickey: c.publickey, rating: 4, notes: NOTE })
  assert.equal(rec.notes, NOTE, 'la tuya, en tu ficha')
  assert.equal(rec.rating, 4)
  assert.equal(rec.myRating.notes, '')
  const answer = await a.h.getRatingsForSubject({ subject: c.publickey })
  assert.equal(answer.mine.rating, 4)
  assert.ok(!saw(answer, NOTE))

  // Y otra persona la acepta: la firma vale.
  const b = await device()
  assert.equal((await b.h.mergeEndorsements({ subject: c.publickey, endorsements: [answer.mine] })).merged, 1)
  assert.equal((await b.h.getRatingsForSubject({ subject: c.publickey })).endorsements.length, 1, 'y la puede reenviar')
})

test('una nota vacía no borra la que hay; setPeerNotes la cambia y la borra, sin firmar nada', async () => {
  const a = await device(); const c = await stranger()
  await a.h.setRating({ publickey: c.publickey, rating: 4, notes: NOTE })
  for (const empty of ['', undefined]) {
    assert.equal((await a.h.setRating({ publickey: c.publickey, rating: 3, notes: empty })).notes, NOTE)
  }
  const before = clone(a.store.book[c.publickey].myRating)
  assert.equal((await a.h.setPeerNotes({ publickey: c.publickey, notes: 'otra' })).notes, 'otra')
  assert.equal((await a.h.setPeerNotes({ publickey: c.publickey, notes: '' })).notes, '')
  assert.deepEqual(a.store.book[c.publickey].myRating, before)
})

test('la fachada de Node la guarda en su archivo solo en la ficha', async () => {
  const dir = tmp('node'); const c = await stranger()
  const id = await Identity.connect({ dir })
  await id.setRating(c.publickey, 5, 'primera')
  await id.setPeerNotes(c.publickey, NOTE)
  assert.equal((await id.getPeer(c.publickey)).notes, NOTE)
  const file = fs.readdirSync(dir).find((f) => /^peers\..+\.json$/.test(f))
  const rec = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'))[c.publickey]
  assert.equal(rec.notes, NOTE)
  assert.equal(rec.myRating.notes, '')
  id.destroy(); fs.rmSync(dir, { recursive: true, force: true })
})

// ----- solo la nota -----

test('solo nota: no crea ni reparte una calificación', async () => {
  const a = await device()
  for (const rating of [0, null, undefined]) {
    const c = await stranger()
    const rec = await a.h.setRating({ publickey: c.publickey, rating, notes: NOTE })
    assert.equal(rec.notes, NOTE)
    assert.equal(rec.myRating, undefined)
    assert.equal(rec.rating, undefined)
    assert.equal((await a.h.getRatingsForSubject({ subject: c.publickey })).mine, null)
  }
})

test('un 0 de verdad sigue siendo una calificación', async () => {
  const a = await device(); const c = await stranger(); const d = await stranger()
  assert.equal((await a.h.setRating({ publickey: c.publickey, rating: 0 })).myRating.rating, 0, 'sin nota')
  await a.h.setRating({ publickey: d.publickey, rating: 4 })
  assert.equal((await a.h.setRating({ publickey: d.publickey, rating: 0, notes: NOTE })).myRating.rating, 0, 'bajándola')
})

// ----- lo que ya estaba guardado -----

test('nota antigua guardada: no sale nunca, la nota se conserva y se vuelve a firmar', async () => {
  const a = await device(); const c = await stranger()
  a.store.book[c.publickey] = { publickey: c.publickey, lastSeen: 1000, rating: 3, myRating: { subject: c.publickey, rating: 3, notes: NOTE, ratedBy: a.me, issuedAt: 1000, signature: 'AAAA' } }
  const again = await device({ store: a.store })
  const { mine } = await again.h.getRatingsForSubject({ subject: c.publickey })
  assert.equal(mine.rating, 3)
  assert.equal(mine.notes, '')
  assert.equal(mine.issuedAt, 1001, 'sustituye a la que llevaba la nota')
  assert.equal((await again.h.getPeer({ publickey: c.publickey })).notes, NOTE)
  const b = await device()
  assert.equal((await b.h.mergeEndorsements({ subject: c.publickey, endorsements: [mine] })).merged, 1)
})

test('con la maestra bajo candado no se entrega; al abrirla se firma sola', async () => {
  let open = true
  const keyLock = { seal: async (text) => Buffer.from(text).toString('base64'), open: async (blob) => (open ? Buffer.from(blob, 'base64').toString() : null) }
  const a = await device({ keyLock }); const c = await stranger()
  a.store.book[c.publickey] = { publickey: c.publickey, lastSeen: 1000, rating: 3, notes: NOTE, myRating: { subject: c.publickey, rating: 3, notes: NOTE, ratedBy: a.me, issuedAt: 1000, signature: 'AAAA' } }
  open = false
  const locked = await device({ store: a.store, keyLock })
  assert.equal(locked.core.masterLocked, true)
  assert.equal((await locked.h.getRatingsForSubject({ subject: c.publickey })).mine, null)
  assert.equal((await locked.h.getPeer({ publickey: c.publickey })).notes, NOTE, 'la nota sigue a la vista')
  open = true
  await locked.core.reloadMasterKey()
  await until(() => locked.store.book[c.publickey].myRating.signature, 'volver a firmar al abrir')
  assert.equal((await locked.h.getRatingsForSubject({ subject: c.publickey })).mine.notes, '')
})

// ----- opiniones de otros -----

test('opinión ajena con nota: cuenta aquí, no se guarda la nota y no se reenvía', async () => {
  const b = await device(); const c = await stranger(); const rater = await stranger()
  const r = await b.h.mergeEndorsements({ subject: c.publickey, endorsements: [await rater.rate(c.publickey, 2, OTHER_NOTE)] })
  assert.equal(r.merged, 1)
  const rec = await b.h.getPeer({ publickey: c.publickey })
  assert.equal(rec.endorsements[0].rating, 2)
  assert.ok(!saw(b.store, OTHER_NOTE))
  assert.deepEqual((await b.h.getRatingsForSubject({ subject: c.publickey })).endorsements, [])

  // Cuando esa persona actualiza y la manda sin nota, vuelve a poderse reenviar.
  await b.h.mergeEndorsements({ subject: c.publickey, endorsements: [await rater.rate(c.publickey, 2, '', Date.now() + 5)] })
  assert.equal((await b.h.getRatingsForSubject({ subject: c.publickey })).endorsements.length, 1)
})

test('nada se cuela por donde la firma no mira: nota que no es texto, campos de más', async () => {
  const b = await device(); const c = await stranger(); const r1 = await stranger(); const r2 = await stranger()
  await b.h.mergeEndorsements({
    subject: c.publickey,
    endorsements: [await r1.rate(c.publickey, 2, { text: OTHER_NOTE }), { ...await r2.rate(c.publickey, 3, ''), extra: OTHER_NOTE }]
  })
  assert.ok(!saw(b.store, OTHER_NOTE))
  assert.ok(!saw(await b.h.getRatingsForSubject({ subject: c.publickey }), OTHER_NOTE))
})

test('opinión ajena con nota ya guardada: se limpia al abrir', async () => {
  const b = await device(); const c = await stranger(); const rater = await stranger()
  b.store.book[c.publickey] = { publickey: c.publickey, lastSeen: 1000, endorsements: [await rater.rate(c.publickey, 2, OTHER_NOTE)] }
  const again = await device({ store: b.store })
  assert.ok(!saw(await again.h.getRatingsForSubject({ subject: c.publickey }), OTHER_NOTE))
  assert.ok(!saw(again.store, OTHER_NOTE))
  assert.equal((await again.h.getPeer({ publickey: c.publickey })).endorsements[0].rating, 2)
})

test('guardar una nota mientras llegan opiniones no la pierde', async () => {
  const b = await device(); const c = await stranger(); const rater = await stranger()
  const endorsements = [await rater.rate(c.publickey, 2, '')]
  await Promise.all([
    b.h.mergeEndorsements({ subject: c.publickey, endorsements }),
    b.h.setRating({ publickey: c.publickey, rating: 4, notes: NOTE })
  ])
  const rec = b.store.book[c.publickey]
  assert.equal(rec.notes, NOTE)
  assert.equal(rec.myRating.rating, 4)
  assert.equal(rec.endorsements.length, 1)
})

// ----- fundir con otros aparatos -----

test('fundir con un aparato viejo: su nota entra en la ficha y su sobre no vuelve a salir', async () => {
  const a = await device(); const c = await stranger(); const old = await stranger()
  await a.h.setRating({ publickey: c.publickey, rating: 4, notes: 'la de antes' })
  const at = Date.now() + 1000
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: at, rating: 2, notes: NOTE, myRating: await old.rate(c.publickey, 2, NOTE, at) } })
  const { mine } = await a.h.getRatingsForSubject({ subject: c.publickey })
  assert.equal(mine.rating, 2, 'gana la más nueva, como siempre')
  assert.equal(mine.notes, '')
  assert.equal(mine.ratedBy, a.me)
  assert.equal((await a.h.getPeer({ publickey: c.publickey })).notes, NOTE)

  // El aparato viejo la devuelve otra vez, y visto más tarde: el sobre con nota no gana.
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: at + 5000, rating: 2, notes: NOTE, myRating: await old.rate(c.publickey, 2, NOTE, at) } })
  assert.deepEqual((await a.h.getRatingsForSubject({ subject: c.publickey })).mine, mine)
})

test('fundir una ficha que aquí no estaba tampoco trae el sobre con nota', async () => {
  const a = await device(); const c = await stranger(); const old = await stranger(); const rater = await stranger()
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: 1000, rating: 2, notes: NOTE, myRating: await old.rate(c.publickey, 2, NOTE, 1000), endorsements: [await rater.rate(c.publickey, 1, OTHER_NOTE)] } })
  const answer = await a.h.getRatingsForSubject({ subject: c.publickey })
  assert.equal(answer.mine.rating, 2)
  assert.ok(!saw(answer, NOTE) && !saw(a.store, OTHER_NOTE))
  assert.equal((await a.h.getPeer({ publickey: c.publickey })).notes, NOTE)
})

test('entre dos notas gana la última escrita, no la última ficha vista', async () => {
  const a = await device(); const c = await stranger()
  await a.h.setPeerNotes({ publickey: c.publickey, notes: NOTE })
  const later = Date.now() + 5000
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: later, notes: 'vieja', notesAt: 1000 } })
  assert.equal(a.store.book[c.publickey].notes, NOTE)
  await a.h.setPeerNotes({ publickey: c.publickey, notes: '' })
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: later, notes: NOTE, notesAt: 1000 } })
  assert.equal(a.store.book[c.publickey].notes, '', 'una borrada no vuelve')
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: 1, notes: 'nueva', notesAt: later } })
  assert.equal(a.store.book[c.publickey].notes, 'nueva')
})

test('una nota borrada con la versión anterior no resucita desde un aparato viejo', async () => {
  const a = await device(); const c = await stranger(); const old = await stranger()
  a.store.book[c.publickey] = { publickey: c.publickey, lastSeen: 2000, rating: 3, notes: '', myRating: await old.rate(c.publickey, 3, '', 2000) }
  await a.receive({ [c.publickey]: { publickey: c.publickey, lastSeen: 1000, rating: 3, notes: NOTE, myRating: await old.rate(c.publickey, 3, NOTE, 1000) } })
  assert.equal(a.store.book[c.publickey].notes, '')
})

// ----- contra el código de verdad de la versión anterior -----

const PREVIOUS = 'v0.146.4'
let previousDir = null
try {
  const tar = execFileSync('git', ['archive', PREVIOUS, 'vault', 'src', 'package.json'], { cwd: here, stdio: 'pipe', maxBuffer: 1 << 28 })
  previousDir = tmp('previous')
  execFileSync('tar', ['-x', '-C', previousDir], { input: tar })
  fs.symlinkSync(path.join(here, 'node_modules'), path.join(previousDir, 'node_modules'))
} catch (_) { previousDir = null }
test.after(() => { if (previousDir) fs.rmSync(previousDir, { recursive: true, force: true }) })
const skip = previousDir ? false : `sin la etiqueta ${PREVIOUS} en este clon`
const previousCore = async () => (await import(pathToFileURL(path.join(previousDir, 'vault/core.js')).href)).createIdentityCore

test(`la ${PREVIOUS} acepta la firma nueva, y la nueva acepta la suya`, { skip }, async () => {
  const create = await previousCore(); const c = await stranger()
  const now = await device(); const before = await device({ create })
  await now.h.setRating({ publickey: c.publickey, rating: 4, notes: NOTE })
  const { mine } = await now.h.getRatingsForSubject({ subject: c.publickey })
  assert.equal((await before.h.mergeEndorsements({ subject: c.publickey, endorsements: [mine] })).merged, 1)
  assert.ok(!saw(before.store, NOTE))
  const { notes: _, ...bare } = mine
  assert.equal((await before.h.mergeEndorsements({ subject: c.publickey, endorsements: [{ ...bare }] })).total, 1)
  const third = await device({ create })
  assert.equal((await third.h.mergeEndorsements({ subject: c.publickey, endorsements: [bare] })).merged, 1, 'también sin el campo')

  await before.h.setRating({ publickey: c.publickey, rating: 2, notes: OTHER_NOTE })
  const theirs = (await before.h.getRatingsForSubject({ subject: c.publickey })).mine
  assert.equal(theirs.notes, OTHER_NOTE, 'la anterior la manda: es el fallo')
  assert.equal((await now.h.mergeEndorsements({ subject: c.publickey, endorsements: [theirs] })).merged, 1)
  assert.ok(!saw(now.store, OTHER_NOTE))
})

test(`actualizar el aparato de la ${PREVIOUS}, y volver atrás`, { skip }, async () => {
  const create = await previousCore(); const c = await stranger()
  const before = await device({ create })
  await before.h.setRating({ publickey: c.publickey, rating: 4, notes: NOTE })
  const now = await device({ store: before.store })
  assert.equal(now.me, before.me)
  const { mine } = await now.h.getRatingsForSubject({ subject: c.publickey })
  assert.equal(mine.rating, 4); assert.equal(mine.notes, '')
  assert.equal(now.store.book[c.publickey].notes, NOTE)

  const back = await device({ create, store: now.store })
  assert.equal((await back.h.getPeer({ publickey: c.publickey })).notes, NOTE, 'la nota no se pierde')
  assert.ok(!saw(await back.h.getRatingsForSubject({ subject: c.publickey }), NOTE))
})

test(`un aparato de la ${PREVIOUS} se queda con el sobre limpio al fundir`, { skip }, async () => {
  const create = await previousCore(); const c = await stranger()
  const before = await device({ create })
  await before.h.setRating({ publickey: c.publickey, rating: 4, notes: NOTE })
  const now = await device()
  await now.receive(before.store.book)
  await now.h.getRatingsForSubject({ subject: c.publickey })
  await before.receive(now.store.book)
  assert.ok(!saw(await before.h.getRatingsForSubject({ subject: c.publickey }), NOTE))
  assert.equal(before.store.book[c.publickey].notes, NOTE)
})
