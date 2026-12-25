/**
 * Almacén del peer book del vault (nicknames + ratings + endorsements firmados).
 *
 * Migrado de localStorage (~5 MB de techo, compartido) a IndexedDB (cuota grande,
 * non-evictable con `persist()`), porque el peer book crece con los contactos y,
 * sobre todo, con los endorsements del registro de reputación. Patrón idéntico
 * al del store del ecosistema:
 *   - `_peers` en memoria es la VISTA de esta pestaña. La verdad es lo guardado, que comparten
 *     todas las pestañas (cada app abre su iframe): `refreshPeers()` la pone al día.
 *   - `loadPeers()` es SÍNCRONA (lee la vista).
 *   - `initPeerStorage()` (async, en el bootstrap) la rellena desde IndexedDB,
 *     MIGRANDO una sola vez del localStorage viejo. Si IndexedDB no está (modo
 *     privado) cae a localStorage para no perder función.
 *   - `savePeers()` actualiza la vista y guarda SOLO LO QUE CAMBIÓ sobre lo que haya en
 *     IndexedDB, en una transacción (`peerBook.js`): dos pestañas no se borran nada.
 *
 * El módulo es independiente del resto del vault (testeable en aislamiento).
 */

import { diffBooks, patchOf, applyChanges, updateStored } from './peerBook.js'

export const PEERS_STORAGE = 'dotrino.identity.peers' // clave del localStorage VIEJO (migración/fallback)
const IDB_NAME = 'cc-identity'
const IDB_STORE = 'kv'
const IDB_PEERS_KEY = 'peers.v1'
// Flag de reconciliación one-time. Distingue "IndexedDB vacío porque ya
// migramos y el usuario no tiene peers" de "vacío porque nunca migramos (o un
// bug previo escribió {} y enmascaró la migración)". Sin esto, un `{}` escrito
// por error quedaba como objeto truthy y la migración NO se reintentaba jamás,
// perdiendo contactos que SIGUEN intactos en el localStorage viejo.
const IDB_MIGRATED_KEY = 'peers.migrated.v1'

/**
 * La ficha de un contacto: `publickey` y lo que sus pantallas apunten (apodo, avatar, fechas).
 * @typedef {{ publickey: string, firstSeen?: number, lastSeen?: number, changedAt?: number } & Record<string, any>} PeerRecord
 */
/** El libro de contactos: pubkey → ficha. @typedef {Record<string, PeerRecord>} PeerBook */
/**
 * Dónde guarda la app el libro (el almacén de la app nativa).
 * @typedef {{ get (key: string): Promise<any>, put (key: string, val: any): Promise<void> }} PeerBackend
 */

/** @typedef {import('./peerBook.js').BookChanges} BookChanges */

/** @type {PeerBook} */
let _peers = {}
/** La vista tal como quedó la última vez: contra ella se mira qué cambió. @type {PeerBook} */
let _base = {}
/**
 * Lo cambiado aquí que aún no está guardado. Si un guardado falla, entra con el siguiente.
 * @type {Array<{ key: string, changes: BookChanges }>}
 */
let _pending = []
let _fallback = false
/** @type {IDBDatabase | null} */
let _idb = null
/** @type {Promise<void>} */
let _writeChain = Promise.resolve()
/** @type {(() => void) | null} */
let _markDirty = null
/** @type {string | null} */
let _pid = null
/**
 * La cuenta abierta es VOLÁTIL (se entró con usuario y contraseña sin «Recordar»): sus
 * contactos viven en memoria y no se escriben en ninguna parte. Dejar el libro de contactos
 * de alguien en el disco de un equipo prestado sería justo lo que esa forma de entrar
 * promete no hacer.
 */
let _volatile = false

/**
 * Otro almacén para el libro, en vez del IndexedDB de la página: el de la app de iOS
 * (`nativeStore.js`), que es uno para todas las páginas. `{ get(key), put(key, val) }`.
 * Se pone antes de `initPeerStorage`.
 */
/** @type {PeerBackend | null} */
let _backend = null
/** @param {PeerBackend | null | undefined} b */
export function useBackend (b) { _backend = b || null }

/**
 * Registra el callback que marca el estado como "sucio" para el sync.
 * @param {(() => void) | null} fn
 */
export function onDirty (fn) { _markDirty = fn }

/**
 * Multi-perfil: namespacea el peer book por perfil. El core lo llama antes de initPeerStorage.
 * @param {string | null | undefined} pid
 * @param {{ volatile?: boolean }} [opts]
 */
export function setProfile (pid, { volatile: esVolatil = false } = {}) {
  _pid = pid || null
  _volatile = !!esVolatil
  if (_volatile) show({})   // se entra sin contactos y se sale sin dejarlos
}
function peersKey () { return _pid ? `peers.${_pid}.v1` : IDB_PEERS_KEY }

/**
 * Migración: copia el peer book VIEJO (pre-multi-perfil, sin namespace) al perfil `pid`.
 * @param {string} pid
 */
export async function adoptLegacy (pid) {
  if (_backend) return   // el almacén de la app nació después: no hay libro viejo que adoptar
  try {
    _idb = _idb || await openIdb()
    let legacy = await idbGet(_idb, IDB_PEERS_KEY) // 'peers.v1' (viejo)
    if (!legacy || typeof legacy !== 'object' || !Object.keys(legacy).length) {
      try { const raw = localStorage.getItem(PEERS_STORAGE); legacy = raw ? JSON.parse(raw) : null } catch (_) { legacy = null }
    }
    if (legacy && typeof legacy === 'object' && Object.keys(legacy).length) {
      await idbPut(_idb, `peers.${pid}.v1`, legacy)
    }
  } catch (_) { /* sin peers viejos que adoptar */ }
}

/** @returns {Promise<IDBDatabase>} */
function openIdb () {
  return new Promise((resolve, reject) => {
    /** @type {IDBOpenDBRequest} */
    let req
    try { req = indexedDB.open(IDB_NAME, 1) } catch (e) { reject(e); return }
    req.onupgradeneeded = () => {
      const db = req.result
      if (!db.objectStoreNames.contains(IDB_STORE)) db.createObjectStore(IDB_STORE)
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}
/** @param {IDBDatabase} db @param {string} key @returns {Promise<any>} */
function idbGet (db, key) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly')
    const r = tx.objectStore(IDB_STORE).get(key)
    r.onsuccess = () => resolve(r.result)
    r.onerror = () => reject(r.error)
  })
}
/** @param {IDBDatabase} db @param {string} key @param {any} val @returns {Promise<void>} */
function idbPut (db, key, val) {
  return new Promise(/** @param {(v?: void) => void} resolve @param {(e: unknown) => void} reject */ (resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite')
    tx.objectStore(IDB_STORE).put(val, key)
    tx.oncomplete = () => resolve()
    tx.onerror = () => reject(tx.error)
  })
}

/**
 * Leer, cambiar y escribir en UNA transacción: IndexedDB pone en fila a las pestañas.
 * @param {IDBDatabase} db @param {string} key @param {BookChanges[]} list @returns {Promise<PeerBook>}
 */
function idbUpdate (db, key, list) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite')
    const st = tx.objectStore(IDB_STORE)
    /** @type {PeerBook} */
    let result = {}
    /** @type {unknown} */
    let failed = null
    const r = st.get(key)
    r.onsuccess = () => {
      try {
        const { book, dirty } = updateStored(r.result, list)
        result = book
        if (dirty) st.put(book, key)
      } catch (e) { failed = e; tx.abort() }
    }
    tx.oncomplete = () => resolve(result)
    tx.onabort = () => reject(failed || tx.error)
  })
}

/** @param {string} key @returns {PeerBook} */
function readLocal (key) {
  try { const raw = localStorage.getItem(key); return raw ? (JSON.parse(raw) || {}) : {} }
  catch (_) { return {} }
}

/** Deja `book` a la vista. @param {PeerBook} book */
function show (book) { _peers = book; _base = { ...book } }

/** Lo que falta por guardar de `key`. @param {string} key */
const pendingOf = (key) => _pending.filter((p) => p.key === key)

/** Deja a la vista lo guardado, con lo que aún está en camino puesto encima. @param {string} key @param {PeerBook} book */
function showStored (key, book) {
  if (!_volatile && key === peersKey()) show(applyChanges(book, pendingOf(key).map((p) => p.changes)))
}

/** @returns {Promise<PeerBook>} */
export async function initPeerStorage () {
  try { if (typeof navigator !== 'undefined' && navigator.storage?.persist) await navigator.storage.persist() }
  catch (_) { /* best-effort */ }
  await _writeChain   // lo que se estaba guardando (al cambiar de perfil, lo del anterior)
  if (_volatile) { show({}); return _peers }
  const key = peersKey()
  if (_backend) {
    const stored = await _backend.get(key)
    showStored(key, (stored && typeof stored === 'object') ? stored : {})
    return _peers
  }
  try {
    _idb = await openIdb()
    const stored = await idbGet(_idb, key) // peer book DEL perfil activo (namespaceado)
    showStored(key, (stored && typeof stored === 'object') ? stored : {})
  } catch (e) {
    console.warn('[cc-identity] IndexedDB unavailable, falling back to localStorage:', /** @type {{ message?: string } | null} */ (e)?.message)
    _fallback = true
    _idb = null
    showStored(key, readLocal(key))
  }
  return _peers
}

/**
 * Guarda lo pendiente sobre lo que haya en el disco, y deja a la vista el resultado: con lo de aquí
 * y con lo que hayan guardado las demás pestañas.
 * @returns {Promise<void>}
 */
function persistPeers () {
  if (_volatile) return _writeChain   // cuenta volátil: en memoria y en ningún disco
  const key = peersKey()
  /** @param {typeof _pending} saved @param {PeerBook} book */
  const done = (saved, book) => { _pending = _pending.filter((p) => !saved.includes(p)); showStored(key, book) }
  if (_fallback) {
    try {
      const mine = pendingOf(key)
      const { book, dirty } = updateStored(readLocal(key), mine.map((p) => p.changes))
      if (dirty) localStorage.setItem(key, JSON.stringify(book))
      done(mine, book)
    } catch (e) { console.warn('[cc-identity] persist (ls) failed:', /** @type {{ message?: string } | null} */ (e)?.message) }
    return _writeChain
  }
  _writeChain = _writeChain.then(async () => {
    const mine = pendingOf(key)
    const list = mine.map((p) => p.changes)
    if (_backend) {
      const { book, dirty } = updateStored(await _backend.get(key), list)
      if (dirty) await _backend.put(key, book)
      return done(mine, book)
    }
    _idb = _idb || await openIdb()
    try { done(mine, await idbUpdate(_idb, key, list)) }
    catch (e) { try { _idb.close() } catch (_) {} _idb = null; throw e }   // la próxima vez, conexión nueva
  }).catch(e => console.warn('[cc-identity] persist failed, it goes with the next one:', e?.message))
  return _writeChain
}

/** Lo que cambió aquí: a la vista ya, y a guardar. @param {BookChanges} changes */
function commit (changes) {
  show(applyChanges(_base, [changes]))
  if (!changes.size || _volatile) return
  _pending.push({ key: peersKey(), changes })
  persistPeers()
}

/** Trae a la vista lo que hayan guardado las demás pestañas. @returns {Promise<void>} */
export function refreshPeers () { return persistPeers() }

/**
 * Promesa que resuelve cuando se completaron los write-through pendientes (tests).
 * @returns {Promise<void>}
 */
export function flushPeers () { return _writeChain }

/** @returns {PeerBook} */
export function loadPeers () { return _peers }

/**
 * La libreta de `loadPeers()` con lo que se le cambió, sin esperas en medio: lo que falte, se borra.
 * @param {PeerBook} peers
 */
export function savePeers (peers) {
  commit(diffBooks(_base, peers, { forget: true }))
  if (_markDirty) _markDirty()
}

/**
 * Escritura directa (merge del sync): persiste sin marcar dirty. Fundir tarda, y entretanto la
 * libreta pudo cambiar: `from` es la copia de la que se partió, y solo se aplica lo que cambió
 * respecto de ella. Nunca borra a nadie.
 * @param {PeerBook} peers
 * @param {PeerBook} [from]
 */
export function setPeersDirect (peers, from = _base) {
  commit(diffBooks(from, peers, { forget: false }))
}

/**
 * @param {string} publickey
 * @param {Record<string, any>} patch
 * @returns {PeerRecord}
 */
export function upsertPeer (publickey, patch) {
  commit(patchOf(publickey, patch))
  if (_markDirty) _markDirty()
  return _peers[publickey]
}

// Sólo para tests: resetea el estado del módulo (y cierra la conexión IDB).
export function _resetForTest () {
  try { if (_idb && _idb.close) _idb.close() } catch (_) {}
  show({}); _pending = []; _fallback = false; _idb = null; _writeChain = Promise.resolve(); _markDirty = null; _pid = null; _volatile = false
}
