/**
 * Núcleo runtime-agnóstico de la identidad Dotrino.
 *
 * Contiene TODA la criptografía y los handlers del vault, SIN depender de
 * `localStorage`, `iframe`, `IndexedDB` ni `postMessage`. El almacenamiento
 * (kv), el peer book (peers) y el sync se inyectan, de modo que el mismo código
 * corre:
 *   - dentro del iframe del vault (`vault.js` → kv=localStorage, peers=IndexedDB,
 *     sync=Google Drive, transporte=postMessage), y
 *   - headless en Node (`src/node.js` → kv y peers respaldados en archivos,
 *     sync deshabilitado, llamadas directas a los handlers).
 *
 * Sólo usa globals presentes en navegadores modernos y Node ≥ 20:
 * `crypto.subtle`, `crypto.randomUUID`, `crypto.getRandomValues`,
 * `TextEncoder`/`TextDecoder`, `btoa`/`atob`.
 *
 * NO reimplementa el protocolo: es la única fuente de verdad de la cripto del
 * vault, compartida por todos los runtimes.
 */

import { signDelegationWith } from './capabilities.js'
import * as Acta from './acta.js'
import * as Content from './content.js'
import { syncPeers, stampOf } from './peerSync.js'
import { hasNote, withoutNote, shareable, takeNotesOut, takeNotesOutOfBook, newerNote } from './privateNotes.js'
import { assertionBody, cleanScopes, claimsAllowed, ASSERTION_DEFAULT_TTL_MS, ASSERTION_MAX_TTL_MS } from './assertion.js'
import { pubkeyId as pubkeyIdOf, signWithDevice, keyLabel } from './capabilities.js'
import { bufToBase64, base64ToBuf, encryptFor, decryptFrom } from './e2e.js'
import { enrollDevice as remoteEnroll, requestSign as remoteSign, requestStore as remoteStore, requestDevices as remoteDevices, requestRenew as remoteRenew, requestAdmin as remoteAdmin, requestApproval as remoteApproval, requestRenounce as remoteRenounce, checkMembership as remoteCheck, requestDrawer as remoteDrawer, registerLocalVault } from './remote.js'

/**
 * Almacén clave → texto, síncrono (localStorage, o lo que lo imite en Node y en la app).
 * @typedef {{ getItem (k: string): string | null, setItem (k: string, v: string): void, removeItem (k: string): void }} Kv
 */
/**
 * Una llave que firma o deriva: una CryptoKey, o un asa de una llave que vive fuera (el chip).
 * @typedef {import('./capabilities.js').SigningKey | { external: true, kid?: string, sign: (bytes: Uint8Array) => Promise<string>, deriveBits?: (peerPubJwkStr: string) => Promise<ArrayBuffer>, paired?: (account: any) => Promise<any> }} PrivateKeyLike
 */
/**
 * Lo que se guarda de un par en el almacén de llaves.
 * @typedef {{ privateKey: PrivateKeyLike, publicJwk: JsonWebKey }} StoredPair
 */
/**
 * Dónde viven las llaves privadas: IndexedDB en el navegador (CryptoKey no extraíble), o el
 * chip del teléfono (`externalKeys.js`), que además sabe crearlas e importarlas.
 * @typedef {object} KeyStore
 * @property {(name: string) => Promise<any>} get
 * @property {(name: string, rec: any) => Promise<void>} set
 * @property {(name: string) => Promise<void>} remove
 * @property {(kind: 'sign' | 'enc', name: string) => Promise<StoredPair>} [create]
 * @property {(pair: { sign: { name: string, privateJwk: JsonWebKey, publickey: string }, enc: { name: string, privateJwk: JsonWebKey | null, publickey: string | null } }) => Promise<void>} [importPair]
 */

/**
 * El libro de contactos que usa el núcleo: la interfaz de `vault/peerStore.js`.
 * @typedef {{ initPeerStorage (): Promise<import('./peerStore.js').PeerBook>,
 *   loadPeers (): import('./peerStore.js').PeerBook, savePeers (p: import('./peerStore.js').PeerBook): void,
 *   setPeersDirect (p: import('./peerStore.js').PeerBook, from?: import('./peerStore.js').PeerBook): void,
 *   refreshPeers? (): Promise<void>,
 *   upsertPeer (publickey: string, patch: Record<string, any>): import('./peerStore.js').PeerRecord,
 *   onDirty (fn: (() => void) | null): void,
 *   setProfile? (pid: string | null, opts?: { volatile?: boolean }): void | Promise<void>,
 *   adoptLegacy? (pid: string): void | Promise<void> }} CorePeers
 */
/**
 * El candado de la maestra: sella y abre con la llave que sale de la contraseña del perfil.
 * Cerrado, `open` devuelve `null`.
 * @typedef {{ seal? (plaintext: string): Promise<any>, open? (sealed: any): Promise<string | null> }} KeyLock
 */
/**
 * Lo que el núcleo necesita de quien lo monta (el iframe, Node o la app).
 * @typedef {object} CoreDeps
 * @property {Kv} kv  almacén síncrono estilo localStorage (keypairs, me, nonces)
 * @property {CorePeers} peers  el libro de contactos
 * @property {((cfg: { fileName: string, kind: string, exportLocal: () => Promise<any>, applyMerged: (merged: any) => Promise<void>, mergeFn: (local: any, remote: any) => Promise<{ merged: any, changed: boolean }> }) => any) | null} [makeSync]
 *   fábrica del respaldo en Drive (`createSync`); sin ella, los `sync*` lanzan
 * @property {KeyStore | null} [keyStore]  dónde viven las llaves privadas; sin él, JWK en `kv`
 * @property {Kv | null} [sessionKv]  lo de esta pestaña (`sessionStorage`)
 * @property {boolean} [removeAccountOnExpulsion]
 * @property {KeyLock | null} [keyLock]
 * @property {((q: { origin: string, scopes: string[], already: string[], onBehalfOf: string | null }) => Promise<boolean> | boolean) | null} [askConsent]
 */

/**
 * Un perfil de la lista de este aparato.
 * @typedef {{ id: string, name?: string, pubkey?: string | null, pendingJoin?: boolean } & Record<string, any>} ProfileEntry
 */
/**
 * Un par cargado: la privada (CryptoKey o el asa del chip; `null` con el candado echado) y la pública.
 * @typedef {{ privateKey: any, publicKey: CryptoKey, publicJwk: JsonWebKey, locked?: boolean }} LoadedPair
 */

/**
 * El emparejamiento guardado con la bóveda: su papel, a quién y por dónde.
 * @typedef {{ cert: any, master: string, proxy: string, deviceId?: string, pairedAt?: number, account?: string } & Record<string, any>} VaultLink
 */
/** @typedef {import('./remote.js').DeviceKey} DeviceKey */

/** @typedef {import('./acta.js').Acta} Acta */

/**
 * Los parámetros de un manejador: llegan por `postMessage` (de cualquier aplicación) o por la
 * API de Node, sin comprobar. Cada manejador valida lo que usa.
 * @typedef {Record<string, any>} HandlerParams
 */

export const KEY_STORAGE = 'dotrino.identity.keypair'
export const ENC_KEY_STORAGE = 'dotrino.identity.enc-keypair'
export const ME_STORAGE = 'dotrino.identity.me'
export const NONCE_STORAGE = 'dotrino.identity.nonces' // replay window
export const DELEGATIONS_STORAGE = 'dotrino.identity.delegations'   // caps emitidas
export const REVOCATIONS_STORAGE = 'dotrino.identity.revocations'   // nonces revocados
export const VAULT_DEVICE_STORAGE = 'dotrino.identity.vault.device' // sub-clave D de ESTE dispositivo (custodia en el iframe)
export const VAULT_CERT_STORAGE = 'dotrino.identity.vault.cert'     // { cert, master, proxy, deviceId, pairedAt }
export const ACTA_STORAGE = 'dotrino.identity.acta'                 // acta de perfil vigente (quién es del perfil y qué puede)
export const ACTA_HISTORY_STORAGE = 'dotrino.identity.acta.history' // últimas actas selladas (§1.3)
export const PENDING_JOIN_STORAGE = 'dotrino.identity.pendingJoin'  // «nací para adoptar la cuenta de otro»
export const RENOUNCE_STORAGE = 'dotrino.identity.renounced'        // renuncias propias aún no absorbidas por el master
export const GRANTS_STORAGE = 'dotrino.identity.grants'             // qué le concediste a cada origen (permiso por origen)
export const LOGIN_STORAGE = 'dotrino.identity.login'               // se entró con usuario y contraseña: { user, address, sid, … }
// Multi-perfil por dispositivo: lista de perfiles + el activo. Cada perfil tiene su propio
// namespace `dotrino.identity.p.<id>.<suffix>` para TODAS las claves de arriba (keypair, me, etc.).
export const PROFILES_STORAGE = 'dotrino.identity.profiles' // [{ id, name, pubkey }]
export const CURRENT_STORAGE = 'dotrino.identity.current'   // id del perfil activo

const NONCE_TTL_MS = 5 * 60 * 1000
/** El proxio del ecosistema. No hay otro: quien quiera el suyo lo dice al llamar. */
const DEFAULT_PROXY = 'wss://proxy.dotrino.com'
/**
 * EL PILAR DE LA BÓVEDA, EN UNA VARIABLE Y NO ESCRITO EN EL `import`. No es un capricho de
 * estilo: **este archivo lo empaqueta cada app** —`capabilities.js` tira de él— y
 * `@dotrino/vault` no es dependencia de ninguna, ni debe serlo: arrastraría el OPAQUE en
 * WASM (~270 KB) a las treinta. Con el nombre escrito, el empaquetador intenta resolverlo
 * al construir y **el build de la app se cae**, aunque nunca vaya a ejecutar esa línea.
 *
 * Lo que hay detrás solo corre en el iframe de identidad, que lo resuelve con su import map
 * (o en Node, donde el paquete está instalado).
 */
const PILAR_VAULT = '@dotrino/vault'

// ----- crypto helpers (puros) -----

/** @param {any} v @returns {string} */
export function canonicalStringify (v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  // Un array con `undefined` va como `null`, igual que en JSON.stringify.
  if (Array.isArray(v)) return '[' + v.map((/** @type {unknown} */ x) => x === undefined ? 'null' : canonicalStringify(x)).join(',') + ']'
  // Una clave con `undefined` NO existe, igual que en JSON.stringify: antes salía como
  // `"k":undefined` (ni siquiera es JSON) y lo firmado en memoria no cuadraba con lo mismo
  // leído del disco o de la red (el directorio de nombres, 2026-10-15).
  const ks = Object.keys(v).filter((k) => v[k] !== undefined).sort()
  return '{' + ks.map(k => JSON.stringify(k) + ':' + canonicalStringify(v[k])).join(',') + '}'
}

// El sobre de persona a persona y sus piezas viven en e2e.js (puras, sin el par de este núcleo).
export { bufToBase64, base64ToBuf }

/** @param {any} privateKey  CryptoKey ECDSA, o el asa de una llave del chip @param {Uint8Array<ArrayBuffer>} bytes @returns {Promise<string>} */
async function signBytes (privateKey, bytes) {
  if (privateKey?.external) return privateKey.sign(bytes) // el chip del teléfono (ver rawSign)
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: { name: 'SHA-256' } }, privateKey, bytes)
  return bufToBase64(sig)
}

/** @param {string} publicJwkStr @param {Uint8Array<ArrayBuffer>} bytes @param {string} signatureBase64 @returns {Promise<boolean>} */
async function verifyBytes (publicJwkStr, bytes, signatureBase64) {
  let publicKey
  try {
    const jwk = JSON.parse(publicJwkStr)
    publicKey = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
  } catch (_) {
    return false
  }
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: { name: 'SHA-256' } },
    publicKey,
    base64ToBuf(signatureBase64),
    bytes
  )
}

/*
 * Crea el núcleo de identidad sobre los backends inyectados: `createIdentityCore`, más abajo.
 * Las dependencias (`deps`) están descritas en el tipo `CoreDeps`.
 */
// Campos personales estándar del perfil (escalares fijos), con su cap de longitud.
// Cada uno tiene un flag `<campo>Visible` (booleano) para mostrar/ocultar al compartir.
/** @type {Array<[string, number]>} */
const STD_FIELD_CAPS = [
  ['nombres', 60], ['apellidos', 60], ['email', 120], ['telefono', 40], ['direccion', 200]
]
// Datos sensibles: OCULTOS por defecto. `publicMe` solo los incluye si su flag === true
// (los demás campos estándar se comparten salvo que su flag sea false).
const STD_FIELDS_SENSITIVE = new Set(['telefono', 'direccion'])

/**
 * QUÉ CLASE ES CADA DATO DEL PERFIL: `public` o `private`
 * (`dotrino-vault/docs/datos-del-perfil.md` §2).
 *
 * La regla no es nueva —es la que ya decidía `publicMe()`: lo que marcaste visible es lo
 * que ve quien pregunta desde fuera—. Lo que cambia es que ahora decide **cómo se guarda**:
 * en claro o en sobre. Por eso vive aquí, exportada y a nivel de módulo, en vez de escondida
 * dentro de una función: es política y hay que poder mirarla y probarla.
 *
 * Sensibles (teléfono, dirección) OCULTOS salvo que su marca diga que sí, explícitamente.
 * El resto se comparte salvo que digas que no.
 */
/**
 * @param {Record<string, any>} [m]
 * @returns {Record<string, 'public' | 'private'>}
 */
export function profileFieldClasses (m = {}) {
  /** @type {Record<string, 'public' | 'private'>} */
  const out = {}
  /** @param {boolean} esPublico @returns {'public' | 'private'} */
  const clase = (esPublico) => (esPublico ? 'public' : 'private')
  if (m.nickname) out.nickname = clase(true)
  if (m.avatar) out.avatar = clase(m.avatarVisible !== false)
  for (const [k] of STD_FIELD_CAPS) {
    if (!m[k]) continue
    out[k] = clase(STD_FIELDS_SENSITIVE.has(k) ? (m[k + 'Visible'] === true) : (m[k + 'Visible'] !== false))
  }
  return out
}

// Sanea un patch de perfil (avatar/links/fields/nickname + campos estándar). Cada link/field
// lleva `visible` (oculto = no se comparte). Caps de tamaño para no inflar el `me`. Los ids los pone la UI.
/**
 * @param {Record<string, any>} [patch]
 * @returns {Record<string, any>}
 */
function sanitizeProfilePatch (patch = {}) {
  /** @type {Record<string, any>} */
  const out = {}
  if (typeof patch.nickname === 'string') out.nickname = patch.nickname.slice(0, 40)
  // Campos personales estándar (Nombres/Apellidos/Correo/Teléfono/Dirección) + su visibilidad.
  for (const [k, cap] of STD_FIELD_CAPS) {
    if (typeof patch[k] === 'string') out[k] = patch[k].slice(0, cap)
    const vk = k + 'Visible'
    if (typeof patch[vk] === 'boolean') out[vk] = patch[vk]
  }
  if (patch.avatar === null) out.avatar = null
  else if (typeof patch.avatar === 'string') out.avatar = patch.avatar.slice(0, 120000) // ~90KB: data-URI 250x250
  if (typeof patch.avatarVisible === 'boolean') out.avatarVisible = patch.avatarVisible
  if (Array.isArray(patch.links)) {
    // Filtra vacíos ANTES del tope: un draft vacío no debe consumir cupo ni desplazar un enlace real.
    out.links = patch.links.slice(0, 100).map((/** @type {any} */ l) => ({
      id: String(l?.id || '').slice(0, 24),
      type: String(l?.type || 'web').slice(0, 16),
      value: String(l?.value || '').slice(0, 200),
      visible: l?.visible !== false
    })).filter((l) => l.value).slice(0, 30)
  }
  if (Array.isArray(patch.fields)) {
    out.fields = patch.fields.slice(0, 20).map((/** @type {any} */ f) => ({
      id: String(f?.id || '').slice(0, 24),
      label: String(f?.label || '').slice(0, 40),
      value: String(f?.value || '').slice(0, 280),
      visible: f?.visible !== false
    })).filter((f) => f.label || f.value)
  }
  return out
}

/**
 * `askConsent` es CÓMO SE PREGUNTA, y lo pone quien monta el núcleo (el iframe pinta su
 * propio panel; en Node no hay a quién preguntar). Se inyecta en vez de vivir aquí porque
 * este módulo no toca interfaz — y porque QUIÉN pinta importa: un panel dibujado por la
 * aplicación que pide sería la aplicación aprobándose a sí misma.
 *
 * Si no se inyecta, no se concede nada nuevo: sin forma de preguntar, la respuesta es no.
 *
 * @param {CoreDeps} deps
 */
export async function createIdentityCore ({ kv: hostKv, peers, makeSync = null, keyStore: hostKeyStore = null, sessionKv = null, removeAccountOnExpulsion = true, keyLock = null, askConsent = null }) {
  const {
    initPeerStorage, loadPeers, savePeers, setPeersDirect, upsertPeer, onDirty
  } = peers

  // ----- CUENTAS DE PASO: entrar en un equipo que NO es tuyo -----
  //
  // Una cuenta de paso es la que se abre con usuario y contraseña SIN marcar «Recordar»
  // (`temporary-access.md` §3.4). No es una cuenta de este navegador: es de ESTA PESTAÑA, y
  // desaparece —entera, con su llave— en cuanto la pestaña se va.
  //
  // Lo primero que se intentó fue tenerla solo en memoria, que suena mejor y no sirve: el
  // iframe de identidad muere con cada navegación, así que entrar y pulsar el primer enlace
  // te dejaba fuera otra vez. Así que se guarda como cualquier otra —la llave, `CryptoKey`
  // NO EXTRAÍBLE en IndexedDB, nunca en claro— y lo que cambia es QUIÉN la ve y CUÁNTO dura:
  //
  //   · **no entra en la lista de perfiles del disco**, así que ninguna otra pestaña la ve
  //     ni puede cambiarse a ella; la lista de esta pestaña la lleva en memoria;
  //   · **no toca el puntero del perfil activo**: al cerrar, este navegador vuelve a la
  //     cuenta que tenía, sin haberse enterado;
  //   · **la reclama la pestaña** (`sessionStorage`, que es por pestaña y sobrevive a
  //     navegar) y la mantiene viva un latido cada 20 s;
  //   · **el primer arranque que vea una sin latido la borra**, con sus llaves.
  //
  // Lo que eso NO tapa, dicho claro: si el navegador se cierra de golpe y nadie vuelve a
  // abrir Dotrino en esa máquina, la llave se queda ahí —cifrada y no extraíble— hasta que
  // alguien lo haga, y ese alguien la borra antes de poder usarla. Salir la borra en el acto.
  const VOLATILE_STORAGE = 'dotrino.identity.volatile'        // { <pid>: último latido }
  const VOLATILE_CLAIM = 'dotrino.identity.volatile.claim'    // en sessionKv: la de ESTA pestaña
  const VOLATILE_STALE_MS = 90_000
  const VOLATILE_BEAT_MS = 20_000
  /** @type {Set<string | null>} */
  const volatilePids = new Set()
  /** @type {ProfileEntry[]} */
  let volatileProfiles = []
  /** @type {ReturnType<typeof setInterval> | null} */
  let volatileBeat = null
  const rawKv = hostKv
  const keyStore = hostKeyStore

  /** @returns {Record<string, number>} */
  const loadVolatile = () => { try { return JSON.parse(hostKv.getItem(VOLATILE_STORAGE) || '{}') || {} } catch (_) { return {} } }
  /** @param {Record<string, number>} m */
  const saveVolatile = (m) => hostKv.setItem(VOLATILE_STORAGE, JSON.stringify(m))
  /** @param {string} pid */
  const beatVolatile = (pid) => { const m = loadVolatile(); m[pid] = Date.now(); saveVolatile(m) }
  /** @param {string} pid */
  const keepBeating = (pid) => {
    if (volatileBeat) clearInterval(volatileBeat)
    beatVolatile(pid)
    const beat = setInterval(() => beatVolatile(pid), VOLATILE_BEAT_MS)
    volatileBeat = beat
    // En el navegador, que el latido no impida cerrar nada.
    try { beat.unref?.() } catch (_) {}
  }

  // ----- multi-perfil: kv SCOPEADO por el perfil activo -----
  // Todas las claves `dotrino.identity.*` (keypair, me, nonces, delegations, vault.*) se
  // namespacean transparentemente bajo `dotrino.identity.p.<currentPid>.*`. Las dos claves
  // globales (lista de perfiles + activo) usan el kv crudo. Cambiar de perfil = setear el
  // activo; la app recarga la página y re-inicializa con el nuevo (no reactivo, por diseño).
  /** @type {string | null} */
  let currentPid = null
  /** @param {string} k @returns {string} */
  const _scoped = (k) => (!currentPid || k === PROFILES_STORAGE || k === CURRENT_STORAGE)
    ? k : k.replace(/^dotrino\.identity\./, `dotrino.identity.p.${currentPid}.`)
  /** @type {Kv} */
  const kv = {
    getItem: (k) => rawKv.getItem(_scoped(k)),
    setItem: (k, v) => rawKv.setItem(_scoped(k), v),
    removeItem: (k) => rawKv.removeItem(_scoped(k))
  }
  /** @returns {ProfileEntry[]} */
  const loadProfiles = () => {
    /** @type {ProfileEntry[]} */
    let list = []
    try { list = JSON.parse(hostKv.getItem(PROFILES_STORAGE) || '[]') || [] } catch { list = [] }
    return volatileProfiles.length ? [...list, ...volatileProfiles] : list
  }
  /** Lo volátil se queda en memoria; al disco va solo el resto. */
  /** @param {ProfileEntry[]} list */
  const saveProfiles = (list) => {
    if (volatilePids.size) volatileProfiles = list.filter((p) => volatilePids.has(p.id))
    hostKv.setItem(PROFILES_STORAGE, JSON.stringify(list.filter((p) => !volatilePids.has(p.id))))
  }

  // ----- la MARCA de «este perfil nació para adoptar la cuenta de una bóveda» -----
  // Unirse a otra cuenta borra la que este perfil tenía, así que no puede pasar por
  // accidente ni deducirse de heurísticas tipo «parece vacío»: se pide a propósito con
  // `createProfile({ forVault: true })` y esa marca es el único permiso que vale.
  // Además identity NO PUEDE ver el contenido del store (vive en otro origen), así que
  // «vacío» no es algo que pueda comprobar por su cuenta.
  // Ver `dotrino-vault/docs/vinculacion-de-cuentas.md` §5.1.
  // La marca vive en DOS sitios porque hay dos formas de tener perfiles: en el
  // navegador son entradas de una lista dentro del mismo almacén (`pendingJoin` en la
  // entrada), y en la bóveda es UN directorio por perfil, donde esa lista está vacía y
  // no hay ninguna entrada que marcar. El kv es lo único que existe siempre y ya está
  // acotado al perfil abierto, así que ahí va la marca de la bóveda.
  /** @param {string | null} [pid] @returns {boolean} */
  const isPendingJoin = (pid = currentPid) =>
    kv.getItem(PENDING_JOIN_STORAGE) === '1' || !!loadProfiles().find((p) => p.id === pid)?.pendingJoin
  /** @param {string | null} [pid] */
  const clearPendingJoin = (pid = currentPid) => {
    try { kv.removeItem(PENDING_JOIN_STORAGE) } catch (_) {}
    const list = loadProfiles(); const e = list.find((p) => p.id === pid)
    if (e?.pendingJoin) { delete e.pendingJoin; saveProfiles(list) }
  }

  // ----- keypair loaders -----
  // Con `keyStore` (IndexedDB del navegador): la privada vive como CryptoKey
  // NO EXTRACTABLE — puede FIRMAR/DERIVAR pero nadie (ni este código, ni un XSS)
  // puede leer sus bytes. Migración transparente: si existe el JWK plano viejo en
  // kv, se importa como no extractable y se BORRA el plano. Sin keyStore
  // (Node/tests) se conserva el comportamiento kv anterior.

  /** @type {Record<'sign' | 'enc', { algo: EcKeyImportParams, privUses: KeyUsage[], pubUses: KeyUsage[], pairUses: KeyUsage[] }>} */
  const ALGO_OF = {
    sign: { algo: { name: 'ECDSA', namedCurve: 'P-256' }, privUses: ['sign'], pubUses: ['verify'], pairUses: ['sign', 'verify'] },
    enc: { algo: { name: 'ECDH', namedCurve: 'P-256' }, privUses: ['deriveBits', 'deriveKey'], pubUses: [], pairUses: ['deriveBits', 'deriveKey'] }
  }

  /**
   * @param {'sign' | 'enc'} kind
   * @param {string} storageKey
   * @returns {Promise<LoadedPair>}
   */
  async function loadOrCreatePair (kind, storageKey) {
    const { algo, privUses, pubUses, pairUses } = ALGO_OF[kind]
    /** @param {JsonWebKey} jwk */
    const importPub = (jwk) => crypto.subtle.importKey('jwk', jwk, algo, true, pubUses)
    if (keyStore) {
      const name = _scoped(storageKey)
      const stored = await keyStore.get(name).catch(() => null)
      if (stored?.privateKey && stored?.publicJwk) {
        return { privateKey: stored.privateKey, publicKey: await importPub(stored.publicJwk), publicJwk: stored.publicJwk }
      }
      // migrar el JWK plano viejo (si hay) → no extractable + borrar el plano
      const raw = kv.getItem(storageKey)
      if (raw) {
        try {
          const { privateJwk, publicJwk } = JSON.parse(raw)
          const privateKey = await crypto.subtle.importKey('jwk', privateJwk, algo, false, privUses)
          await keyStore.set(name, { privateKey, publicJwk })
          kv.removeItem(storageKey)
          return { privateKey, publicKey: await importPub(publicJwk), publicJwk }
        } catch (_) {}
      }
      // El ANFITRIÓN puede crear la llave fuera (dentro de la app de Android: en el chip del
      // teléfono, `vault/vault.js`). Guarda él su registro y devuelve un asa externa. Sin
      // `create` —el navegador y las ~30 apps— el camino es el de siempre.
      if (keyStore.create) {
        const made = await keyStore.create(kind, name)
        return { privateKey: made.privateKey, publicKey: await importPub(made.publicJwk), publicJwk: made.publicJwk }
      }
      const pair = await crypto.subtle.generateKey(algo, false, pairUses) // privada NO extractable
      const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
      await keyStore.set(name, { privateKey: pair.privateKey, publicJwk })
      return { privateKey: pair.privateKey, publicKey: pair.publicKey, publicJwk }
    }
    // ---- camino legado (sin keyStore): JWK en kv, extractable ----
    const raw = kv.getItem(storageKey)
    if (raw) {
      try {
        const guardado = JSON.parse(raw)
        const { publicJwk } = guardado
        // BAJO CANDADO. La mitad PRIVADA viaja sellada con una llave que no está en este
        // disco (la deriva la contraseña del dueño); la PÚBLICA se queda en claro, que es
        // lo que es. Cerrado se devuelve la identidad SIN con qué firmar: se sabe quién
        // eres, no se puede hablar por ti.
        //
        // Y lo que NO se hace, que es el fallo que se paga caro: **no se genera otra**.
        // Un `catch` que cae a `generateKey` con la llave delante, sellada, le cambiaría
        // la identidad a la cuenta y la dejaría fuera de su propio perfil para siempre.
        if (guardado.sealed) {
          const abierto = keyLock?.open ? await keyLock.open(guardado.sealed) : null
          if (!abierto) return { privateKey: null, publicKey: await importPub(publicJwk), publicJwk, locked: true }
          const privateKey = await crypto.subtle.importKey('jwk', JSON.parse(abierto), algo, true, privUses)
          return { privateKey, publicKey: await importPub(publicJwk), publicJwk }
        }
        const privateKey = await crypto.subtle.importKey('jwk', guardado.privateJwk, algo, true, privUses)
        return { privateKey, publicKey: await importPub(publicJwk), publicJwk }
      } catch (e) {
        // Solo se sigue de largo si NO había nada que abrir. Con una llave sellada
        // delante, un error es un error: se propaga en vez de fabricar otra identidad.
        if (String(raw).includes('"sealed"')) throw e
      }
    }
    const pair = await crypto.subtle.generateKey(algo, true, pairUses)
    const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey)
    const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
    await guardarPar(storageKey, privateJwk, publicJwk)
    return { privateKey: pair.privateKey, publicKey: pair.publicKey, publicJwk }
  }

  /**
   * Escribe un par. La MAESTRA, si hay candado ABIERTO, va sellada; todo lo demás, en claro
   * bajo el cifrado en reposo de siempre. Un perfil sin contraseña se queda como estaba.
   *
   * Solo la maestra (dueño, 2026-10-25: la bóveda sirve cerrada). La llave de CIFRADO es de
   * servicio: con ella la bóveda abre la clave de contenido, y sellada bajo la contraseña la
   * bóveda cerrada no podía ni cifrar la lista de variables de la consola. Le pasó a la
   * alojada, cuya identidad nace con el candado ya abierto (2026-10-27).
   */
  /** @param {string} storageKey @param {JsonWebKey} privateJwk @param {JsonWebKey} publicJwk @returns {Promise<void>} */
  async function guardarPar (storageKey, privateJwk, publicJwk) {
    if (storageKey === KEY_STORAGE && keyLock?.seal) {
      const sealed = await keyLock.seal(JSON.stringify(privateJwk))
      if (sealed) return kv.setItem(storageKey, JSON.stringify({ sealed, publicJwk }))
    }
    kv.setItem(storageKey, JSON.stringify({ privateJwk, publicJwk }))
  }

  /**
   * ECHAR EL CANDADO A LA MAESTRA QUE YA EXISTE: se llama al abrir el perfil, cuando la
   * llave de la contraseña está en la mano. Idempotente.
   */
  async function sealMasterKey () {
    const raw = kv.getItem(KEY_STORAGE)
    if (!raw || !keyLock?.seal) return { ok: false, reason: 'no-lock' }
    const guardado = JSON.parse(raw)
    if (guardado.sealed) return { ok: true, already: true }
    await guardarPar(KEY_STORAGE, guardado.privateJwk, guardado.publicJwk)
    return { ok: true, sealed: true }
  }

  /**
   * LA LLAVE DE CIFRADO SALE DE DEBAJO DE LA CONTRASEÑA, al abrir (ver `guardarPar`). Una
   * identidad que la creó con el candado abierto la tiene sellada: se abre con la llave de la
   * contraseña, que ahora está en la mano, y se vuelve a escribir bajo el cifrado en reposo.
   * Es la misma llave: no cambia nada del acta. Sin candado o ya en claro, no hace nada.
   */
  async function unsealEncKeypair () {
    const raw = kv.getItem(ENC_KEY_STORAGE)
    if (!raw) return { ok: false, reason: 'none' }
    const guardado = JSON.parse(raw)
    if (!guardado.sealed) return { ok: true, already: true }
    const abierto = keyLock?.open ? await keyLock.open(guardado.sealed) : null
    if (!abierto) throw Object.assign(new Error('the encryption key is sealed and the lock did not open it'), { code: 'enc-key-sealed' })
    kv.setItem(ENC_KEY_STORAGE, JSON.stringify({ privateJwk: JSON.parse(abierto), publicJwk: guardado.publicJwk }))
    encKeypair = await loadOrCreateEncKeypair()
    encPublickeyJwkStr = JSON.stringify(encKeypair.publicJwk)
    return { ok: true, unsealed: true }
  }

  /**
   * LA LLAVE PARA FIRMAR, o un error con nombre.
   *
   * Todo lo que firme con la maestra pasa por aquí. Cerrada, `keypair.privateKey` es
   * `null` y sin esto reventaría con un `TypeError` a diez marcos de profundidad —
   * ilegible para quien lo recibe e indistinguible de un fallo de red. El código va
   * aparte del texto porque el texto se traduce (ver el contrato de errores).
   */
  function masterKey () {
    if (!keypair?.privateKey) {
      throw Object.assign(new Error('vault locked: the master key is sealed; unlock the profile to sign'), { code: 'vault-locked' })
    }
    return keypair.privateKey
  }

  const loadOrCreateKeypair = () => loadOrCreatePair('sign', KEY_STORAGE)
  const loadOrCreateEncKeypair = () => loadOrCreatePair('enc', ENC_KEY_STORAGE)

  // ----- nonce replay protection (kv-backed) -----

  function loadNonces () {
    try {
      const raw = kv.getItem(NONCE_STORAGE)
      if (!raw) return {}
      const obj = JSON.parse(raw) || {}
      const now = Date.now()
      for (const k of Object.keys(obj)) if (now - obj[k] > NONCE_TTL_MS) delete obj[k]
      return obj
    } catch (_) {
      return {}
    }
  }
  /** @param {Record<string, number>} obj */
  function saveNonces (obj) { kv.setItem(NONCE_STORAGE, JSON.stringify(obj)) }
  /** @param {string} nonce */
  function rememberNonce (nonce) { const o = loadNonces(); o[nonce] = Date.now(); saveNonces(o) }
  /** @param {string} nonce */
  function isFreshNonce (nonce) { return Object.prototype.hasOwnProperty.call(loadNonces(), nonce) }

  // ----- delegaciones de capacidad emitidas + revocaciones (kv-backed) -----

  /** @param {string} key @returns {Record<string, any>} */
  function loadJson (key) { try { return JSON.parse(kv.getItem(key) || '{}') || {} } catch (_) { return {} } }

  // YA NO SE PODA NADA, y el motivo es que la poda existía por el reloj.
  //
  // Antes se tiraba lo VENCIDO, porque la renovación automática firmaba un papel nuevo cada
  // 30 días y sin podar cada aparato dejaba doce entradas muertas al año. Con el papel atado
  // al acta esa renovación desaparece: solo se emite uno nuevo cuando el acta cambia lo que
  // ese aparato puede, y ahí `revokePriorCertsFor` ya retira el anterior. O sea que el
  // registro crece con los CAMBIOS DE POLÍTICA, no con el calendario.
  //
  // Se probó podar «lo que el acta ya no nombra» y se descartó: borra en silencio, y un
  // registro que se borra solo es justo lo que no quieres tener delante cuando estás
  // averiguando qué pasó. Las revocaciones, por lo mismo, son PARA SIEMPRE: se podaban a
  // los 30 días porque para entonces el papel estaba vencido seguro, y sin vencimiento
  // olvidar una revocación lo resucita.
  const loadDelegations = () => loadJson(DELEGATIONS_STORAGE)
  /** @param {Record<string, any>} o */
  const saveDelegations = (o) => kv.setItem(DELEGATIONS_STORAGE, JSON.stringify(o))

  /**
   * Las revocaciones NO se podan por tiempo. Se podaban a los 30 días porque para entonces
   * el papel al que apuntaban estaba vencido seguro; sin vencimiento ese razonamiento se
   * cae, y olvidar una revocación **resucita el papel**. Se quedan mientras el aparato siga
   * en el acta; cuando se le echa, se van con él (`loadDelegations` hace lo mismo).
   */
  function loadRevocations () {
    return loadJson(REVOCATIONS_STORAGE)
  }
  /** @param {Record<string, any>} o */
  const saveRevocations = (o) => kv.setItem(REVOCATIONS_STORAGE, JSON.stringify(o))

  /**
   * Retira todos los certificados vigentes de la llave `sub`, menos `keepNonce` (el recién
   * emitido, cuando esto se llama desde `signDelegation`). Devuelve los nonces retirados.
   * Solo toca las listas locales: avisar al aparato es cosa del mostrador de enrolamiento,
   * que es quien puede firmar la orden de autoborrado.
   */
  /** @param {string} sub @param {string | null} [keepNonce] @returns {string[]} */
  function revokePriorCertsFor (sub, keepNonce) {
    const store = loadDelegations()
    const rev = loadRevocations()
    const now = Date.now()
    /** @type {string[]} */
    const hit = []
    for (const [nonce, d] of Object.entries(store)) {
      if (nonce === keepNonce || d?.sub !== sub || d?.revokedAt) continue
      rev[nonce] = now
      d.revokedAt = now
      hit.push(nonce)
    }
    if (hit.length) { saveRevocations(rev); saveDelegations(store) }
    return hit
  }

  // ----- emparejamiento con el vault del usuario (este dispositivo enrolado) -----
  // Canal de eventos 'vault' (p.ej. el código a tipear durante el emparejamiento).
  /** @type {Set<(payload: any) => void>} */
  const vaultListeners = new Set()
  /** @param {Record<string, any>} p */
  const emitVault = (p) => { for (const fn of vaultListeners) { try { fn(p) } catch (_) {} } }

  /**
   * BORRADO por revocación. Solo lo dispara un `vault.revoked` FIRMADO por la maestra
   * pineada (lo verifica `remote.js` antes de llamar aquí).
   *
   * Se va la CUENTA ENTERA, no solo el enlace. Una cuenta que vivía en una bóveda y de la
   * que te echaron no es «una cuenta sin bóveda»: no es nada. Dejarla ahí —sin acta, sin
   * certificado, con su llave— era dejar un cascarón que seguía saliendo en el conmutador
   * de perfiles, con su nombre y su foto, sin poder hacer nada y sin que nadie supiera qué
   * era ni cómo quitarlo.
   *
   * El aparato no se queda sin cuenta utilizable: al recargar, el arranque estrena una si
   * no quedó ninguna, o entra en la primera que haya. Así al terminar hay exactamente lo
   * que tiene que haber: un dispositivo con su cuenta, listo para usarse o para volver a
   * conectarse a una bóveda.
   *
   * Los pasos van EN ESTE ORDEN a propósito:
   *   1. fuera el enlace y el acta (deja de poder hablar con la bóveda y de enseñar el
   *      perfil del que lo echaron);
   *   2. 'revoked' → `@dotrino/store` borra el store de ESE perfil (apunta al id que ya
   *      tenía fijado, así que da igual lo que hagamos después con el perfil activo);
   *   3. se borra la cuenta;
   *   4. 'account-removed' → la app RECARGA (multi-perfil no es reactivo, por diseño), y
   *      es el ARRANQUE quien deja puesta la que toque: si no queda ninguna estrena la
   *      primera, y si quedan cae a la primera de la lista. Esa decisión ya vivía ahí.
   *
   * El paso 3 es SOLO del navegador (`removeAccountOnExpulsion`). En Node las cuentas las
   * lleva quien hospeda —el daemon del vault tiene su propio registro de perfiles, en
   * `profiles.js`— y borrar una por debajo le dejaría el suyo apuntando a algo que ya no
   * existe. Ahí se borra el enlace y el acta, y de la cuenta decide su dueño.
   */
  const wipeVaultLink = () => {
    try { kv.removeItem(VAULT_CERT_STORAGE); kv.removeItem(VAULT_DEVICE_STORAGE) } catch (_) {}
    try { kv.removeItem(ACTA_STORAGE) } catch (_) {}
    emitVault({ phase: 'revoked' })
    // Sin `await`: quien llama es un manejador de mensajes que no espera nada (y si algo
    // aquí revienta, el enlace y el acta ya se fueron, que es lo que no puede quedar).
    if (removeAccountOnExpulsion) removeThisAccount().catch(() => {})
  }

  /** Borra la cuenta de ESTE dispositivo al ser expulsado; ver `wipeVaultLink`. */
  let removingAccount = false
  async function removeThisAccount () {
    // UNA VEZ: puede haber varias peticiones en vuelo y a todas les llega el mismo aviso.
    if (removingAccount) return
    removingAccount = true
    const gone = currentPid
    try { await purgeProfile(gone) } catch (e) {
      emitVault({ phase: 'account-removed', removed: gone, error: /** @type {any} */ (e)?.message || String(e) })
      return
    }
    // Y ya está: qué cuenta queda puesta lo resuelve el ARRANQUE al recargar, que es donde
    // esa decisión ya vivía —si no queda ninguna estrena la primera, y si quedan cae a la
    // primera de la lista—. No hace falta decidirlo aquí también.
    emitVault({ phase: 'account-removed', removed: gone, current: currentPid })
  }

  /**
   * Deja ABIERTA otra cuenta de este dispositivo: puntero, peers, llaves y `me`. Es lo que
   * el arranque hace con la cuenta activa, en una función, para que crear una cuenta y
   * volver atrás cuando algo falla sean el mismo camino recorrido en los dos sentidos.
   *
   * Ojo: no es «cambiar de cuenta» de cara a las apps (eso exige recargar, multi-perfil no
   * es reactivo). Es dejar esta identidad coherente consigo misma antes de contestar.
   */
  /** @param {string} pid */
  async function openProfileInMemory (pid) {
    currentPid = pid
    // Una cuenta volátil no deja rastro: si escribiera aquí, al cerrar la pestaña el
    // puntero señalaría a una cuenta que ya no existe y las demás pestañas verían cambiar
    // la suya sin haber tocado nada.
    if (!volatilePids.has(pid)) rawKv.setItem(CURRENT_STORAGE, pid)
    await peers.setProfile?.(pid, { volatile: volatilePids.has(pid) })
    await initPeerStorage()
    cleanPeerBook()
    keypair = await loadOrCreateKeypair(); publickeyJwkStr = JSON.stringify(keypair.publicJwk)
    encKeypair = await loadOrCreateEncKeypair(); encPublickeyJwkStr = JSON.stringify(encKeypair.publicJwk)
    const saved = loadMe()
    /** @type {Record<string, any>} */
    const abierto = (saved && saved.publickey === publickeyJwkStr)
      ? { ...saved, encryptionPubkey: encPublickeyJwkStr }
      : { publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr }
    me = abierto
    return { id: pid, name: abierto.nickname || '', pubkey: publickeyJwkStr }
  }

  /**
   * Tira la cuenta que NACIÓ para un emparejamiento que no llegó a término, y vuelve a la
   * que estabas usando.
   *
   * Sin esto, cada intento fallido dejaba una cuenta fantasma —vacía, sin bóveda y encima
   * puesta como activa—: probar tres veces con el código vencido te dejaba tres cuentas
   * que no eran de nadie y la tuya sin abrir. La cuenta que se descarta es siempre una
   * recién creada por `vaultPair`, así que no hay nada dentro que perder.
   */
  /** @param {string} pid @param {string | null} backTo */
  async function discardBornProfile (pid, backTo) {
    try {
      await purgeProfile(pid)
      if (backTo && loadProfiles().some((p) => p.id === backTo)) await openProfileInMemory(backTo)
    } catch (e) {
      console.warn('[identity] could not discard the account born for the pairing:', /** @type {any} */ (e)?.message || e)
    }
  }

  /** El certificado de bóveda guardado en OTRA cuenta de este dispositivo (sin abrirla). */
  /** @param {string} pid @returns {VaultLink | null} */
  const vaultCertOf = (pid) => {
    try {
      const raw = rawKv.getItem(VAULT_CERT_STORAGE.replace(/^dotrino\.identity\./, `dotrino.identity.p.${pid}.`))
      return raw ? JSON.parse(raw) : null
    } catch (_) { return null }
  }

  /**
   * LA LLAVE DE FIRMA DE OTRA CUENTA DE ESTE DISPOSITIVO, sin abrirla ni ponerla activa.
   *
   * Existe para poder PREGUNTAR por los pedidos de cada cuenta sin cambiarse a ella (ver
   * `vaultApprovalsAll`). La privada nunca se ve: en el almacén de llaves es una `CryptoKey`
   * no extraíble y se devuelve tal cual, para firmar y nada más.
   *
   * Tres cosas que NO se hacen aquí, y las tres importan:
   *
   * · **No se mueve `currentPid`.** Abrir otra cuenta «un momento» pisa la identidad en
   *   memoria y además persiste cuál es la activa: cualquier otra llamada que caiga en medio
   *   se atendería con la cuenta equivocada, y una recarga a mitad te deja en otra cuenta.
   * · **No se genera ninguna llave.** Si no está, se dice. Un `catch` que cae a `generateKey`
   *   le cambiaría la identidad a esa cuenta y la dejaría fuera de su propio perfil para
   *   siempre — el mismo fallo que ya está avisado en `loadOrCreatePair`.
   * · **No se abre lo sellado.** Una cuenta del camino legado guarda su privada sellada bajo
   *   su contraseña; sin la frase no hay con qué, y se contesta `profile-locked` en vez de
   *   fingir que no existe.
   */
  /** @param {string} pid @returns {Promise<DeviceKey>} */
  async function signerForProfile (pid) {
    const nombre = KEY_STORAGE.replace(/^dotrino\.identity\./, `dotrino.identity.p.${pid}.`)
    if (keyStore) {
      const guardado = await keyStore.get(nombre).catch(() => null)
      if (guardado?.privateKey && guardado?.publicJwk) {
        return { publickey: JSON.stringify(guardado.publicJwk), privateKey: guardado.privateKey }
      }
    }
    const raw = rawKv.getItem(nombre)
    if (raw) {
      const g = JSON.parse(raw)
      if (g?.sealed) throw Object.assign(new Error('that profile is locked: its key is sealed under its password'), { code: 'profile-locked' })
      if (g?.privateJwk && g?.publicJwk) return { publickey: JSON.stringify(g.publicJwk), privateJwk: g.privateJwk }
    }
    throw Object.assign(new Error('no signing key stored for that profile'), { code: 'no-key' })
  }

  /**
   * LA LLAVE DE CIFRADO DE OTRA CUENTA DE ESTE DISPOSITIVO, sin abrirla ni ponerla activa.
   *
   * El par de `signerForProfile`, y por el mismo motivo: la pantalla de Pedidos enseña los
   * de TODAS las cuentas a la vez, y desde 2026-09-11 cada pedido trae **qué comando está
   * pidiendo las claves** dentro de un sobre cerrado a la llave de ESA cuenta. Sin esto, los
   * pedidos de las demás cuentas se verían sin comando — que es justo el dato por el que se
   * mira la pantalla.
   *
   * Mismas tres reglas que allí: no se mueve `currentPid`, no se genera ninguna llave (si no
   * está, se dice) y una cuenta sellada bajo su contraseña se contesta `profile-locked`.
   */
  /** @param {string | null} pid @returns {Promise<any>} */
  async function encKeyForProfile (pid) {
    if (pid === currentPid) return encKeypair?.privateKey || null
    const { algo, privUses } = ALGO_OF.enc
    const nombre = ENC_KEY_STORAGE.replace(/^dotrino\.identity\./, `dotrino.identity.p.${pid}.`)
    if (keyStore) {
      const guardado = await keyStore.get(nombre).catch(() => null)
      if (guardado?.privateKey) return guardado.privateKey
    }
    const raw = rawKv.getItem(nombre)
    if (raw) {
      const g = JSON.parse(raw)
      if (g?.sealed) throw Object.assign(new Error('that profile is locked: its encryption key is sealed under its password'), { code: 'profile-locked' })
      if (g?.privateJwk) return crypto.subtle.importKey('jwk', g.privateJwk, algo, true, privUses)
    }
    throw Object.assign(new Error('no encryption key stored for that profile'), { code: 'no-key' })
  }

  /**
   * ABRE EL COMANDO DE CADA PEDIDO, aquí dentro, donde están las llaves.
   *
   * La bóveda manda el comando y el path sellados a la llave de cifrado del aparato que
   * pregunta (no los manda en claro: el camino hasta aquí es el proxio, que no cifra). Se
   * abren en el iframe y salen a la página ya legibles: la página no ve ninguna llave, y el
   * único tramo en claro es el `postMessage` entre dos ventanas del mismo navegador.
   *
   * Lo que no se puede abrir se dice (`ctxError`) en vez de quedarse como un pedido sin
   * comando: son cosas distintas y en la pantalla hay que poder distinguirlas.
   */
  /** @param {any} items @param {string | null} pid */
  async function abrirContextos (items, pid) {
    if (!Array.isArray(items) || !items.length) return items
    /** @type {any} */
    let priv = null
    /** @type {string | null} */
    let fallo = null
    try { priv = await encKeyForProfile(pid) } catch (e) { fallo = /** @type {any} */ (e)?.code || 'no-key' }
    /** @type {any[]} */
    const salida = []
    for (const raw of items) {
      const { ctxWrap, ctxEnvelope, ...it } = raw || {}
      if (!ctxWrap || !ctxEnvelope) { salida.push(it); continue }
      if (!priv) { salida.push({ ...it, ctxError: fallo || 'no-key' }); continue }
      try {
        const cek = await Content.openWrap({ wrap: ctxWrap, myEncPrivateKey: priv })
        salida.push({ ...it, ctx: JSON.parse(await Content.decryptWithCek({ cek, envelope: ctxEnvelope })) })
      } catch (e) {
        salida.push({ ...it, ctxError: /** @type {any} */ (e)?.code || 'cannot-open' })
      }
    }
    return salida
  }

  /** La cuenta de este dispositivo que YA está emparejada con la bóveda `master`, si la hay. */
  /** @param {string | null | undefined} master */
  const profilePairedWith = (master) => {
    if (!master) return null
    return loadProfiles().find((p) => vaultCertOf(p.id)?.master === master) || null
  }

  /**
   * Borra un perfil y todo lo suyo. Sin preguntas: el freno de «no te quedes sin ninguna»
   * es de la interfaz y vive en `deleteProfile`.
   */
  /** @param {string | null} id */
  async function purgeProfile (id) {
    const list = loadProfiles().filter((p) => p.id !== id)
    saveProfiles(list)
    // TODO lo que escribe una cuenta. Faltaban tres —el historial de actas, lo que le
    // concediste a cada aplicación y la marca de haber entrado con contraseña—, y en una
    // cuenta de paso eso no es basura: es rastro en un equipo que no es tuyo.
    for (const s of ['keypair', 'enc-keypair', 'me', 'nonces', 'delegations', 'revocations',
      'vault.device', 'vault.cert', 'acta', 'acta.history', 'renounced', 'grants', 'login', 'pendingJoin']) {
      rawKv.removeItem(`dotrino.identity.p.${id}.${s}`)
    }
    // …y sus CryptoKeys no extractables del keyStore (IndexedDB).
    if (keyStore) {
      for (const s of ['keypair', 'enc-keypair']) {
        try { await keyStore.remove(`dotrino.identity.p.${id}.${s}`) } catch (_) {}
      }
    }
    if (currentPid === id) {
      if (list.length) { currentPid = list[0].id; rawKv.setItem(CURRENT_STORAGE, currentPid) }
      else {
        // No queda ninguna: el arranque estrenará la primera. Se borra el puntero, pero
        // `currentPid` se deja como está a propósito — sin él, el kv deja de estar
        // scopeado y cualquier escritura de aquí a la recarga caería en las claves SIN
        // namespace, que son justo las que el arranque adopta como «Perfil 1». Apuntando
        // a un perfil que ya no existe, lo que se escriba es inerte.
        rawKv.removeItem(CURRENT_STORAGE)
      }
    }
    return { ok: true, current: currentPid }
  }

  /**
   * El vault RECHAZÓ una petición diciendo «revocado». Ese mensaje NO va firmado: lo
   * puede falsificar cualquiera que conozca la pubkey de este dispositivo, así que
   * **jamás borra nada** (sería un wipe-DoS: destruir datos ajenos con un mensaje suelto,
   * prohibido por `dotrino-vault/docs/pairing-protocol.md §2.3`). Lo único que hacemos es
   * DEGRADAR: avisar a la app de que la bóveda nos está rechazando, y que sea el usuario
   * quien decida. El borrado real llega por `vault.revoked` firmado (ver `wipeVaultLink`).
   */
  /**
   * Los valores del cajón `transport`, abiertos. Se guardan en memoria unos minutos (nunca en
   * disco): cada credencial TURN no puede costar un viaje a la bóveda.
   */
  let transportCache = /** @type {{ vars: Record<string, string>, at: number, master: string } | null} */ (null)
  const TRANSPORT_CACHE_MS = 5 * 60 * 1000
  async function transportVars () {
    const v = loadVaultCert(); const device = loadVaultDevice()
    if (!v?.cert || !device) throw Object.assign(new Error('this device is not paired with a vault'), { code: 'not-paired' })
    // Por cuenta: cambiar de cuenta no puede devolver el cajón de la anterior.
    if (transportCache && transportCache.master === v.master && Date.now() - transportCache.at < TRANSPORT_CACHE_MS) return transportCache.vars
    maybeRenewVaultCert()
    const ask = () => {
      const now = loadVaultCert()
      return remoteDrawer({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: now?.cert || v.cert, ns: 'transport', onRevoked: wipeVaultLink })
    }
    let got
    try {
      try { got = await ask() } catch (e) {
        // EL PAPEL SE QUEDÓ ATRÁS DEL ACTA: el permiso se dio después de emparejar y el papel no
        // lleva el scope del cajón. Se pone al día el acta (la lista la trae), se pide papel
        // nuevo UNA vez y se vuelve a preguntar. Lo mismo que hace un servicio (`fetchSecrets`).
        if (!/unauthorized: scope/.test(String(/** @type {any} */ (e)?.message || ''))) throw e
        await handlers.listVaultDevices().catch(() => null)
        if (!(await renovarCert().catch(() => null))) throw e
        got = await ask()
      }
    } catch (e) {
      const err = /** @type {any} */ (e)
      if (/unauthorized/.test(String(err?.message || ''))) {
        throw Object.assign(new Error(`the vault did not give this device the transport drawer: it serves it to every device of the account from vaultd 0.202.0 (${String(err.message)})`), { code: 'no-transport-permission' })
      }
      return handleVaultError(e)
    }
    const { openDrawer } = await import(/* @vite-ignore */ `${PILAR_VAULT}/drawer`)
    const acta = loadActa()
    const vars = await openDrawer(got.sealed, {
      openWrap: (/** @type {any} */ wrap) => Content.openWrap({ wrap, myEncPrivateKey: encKeypair.privateKey }),
      acta: got.acta, masterPubkey: v.master, sealers: acta ? Acta.sealersOf(acta) : null, ns: 'transport'
    })
    transportCache = { vars, at: Date.now(), master: v.master }
    return vars
  }

  /** @param {any} e @returns {never} */
  const handleVaultError = (e) => {
    if (e && /\brevoked\b/.test(e.message || '')) emitVault({ phase: 'rejected', reason: e.message })
    throw e
  }
  /**
   * APROBAR O DENEGAR un pedido de OTRA cuenta de este dispositivo.
   *
   * Es el par de `vaultApprovalsAll`: si la pantalla enseña los pedidos de las tres cuentas,
   * el botón «Aprobar» tiene que funcionar en las tres — si no, seguirías teniendo que
   * cambiarte, que es lo que esto vino a quitar. Firma con la llave de ESA cuenta y no toca
   * nada de la activa.
   *
   * Solo lo suyo: sin cert o sin `vault:approve` en ese cert, no hay nada que hacer aquí.
   */
  /** @param {string} pid @param {{ op?: string, id?: string }} [args] */
  async function approvalsDeOtroPerfil (pid, { op, id } = {}) {
    if (!loadProfiles().some((p) => p.id === pid)) throw Object.assign(new Error('that profile does not exist on this device'), { code: 'no-profile' })
    const v = vaultCertOf(pid)
    if (!v?.cert) throw Object.assign(new Error('that profile is not paired with a vault'), { code: 'not-paired' })
    if (!(v.cert.scope || []).includes('vault:approve')) throw Object.assign(new Error('that profile does not approve requests'), { code: 'no-approve' })
    const device = await signerForProfile(pid)
    const r = await remoteApproval({ acta: actaOfProfile(pid), master: v.master, proxy: v.proxy, device, cert: v.cert, op: /** @type {string} */ (op), id })
    // Y EL COMANDO SE ABRE TAMBIÉN AQUÍ, con la llave de ESA cuenta. Sin esto los pedidos de
    // las demás cuentas se veían sin comando —el dato por el que se mira la pantalla— y el
    // fallo era mudo: llegaban con su sobre cerrado y nadie lo abría.
    if (Array.isArray(r?.items)) return { ...r, items: await abrirContextos(r.items, pid) }
    return r
  }

  /** @returns {VaultLink | null} */
  const loadVaultCert = () => { try { return JSON.parse(kv.getItem(VAULT_CERT_STORAGE) || 'null') } catch (_) { return null } }

  /**
   * LA BÓVEDA QUE CORRE AQUÍ MISMO. Cuando esta pestaña o esta extensión ES la bóveda de la
   * cuenta (`startBrowserVault` de `@dotrino/vault`), administrarla y aprobar sus pedidos se
   * hace con el MISMO protocolo que contra el binario, firmado con la llave del perfil y con
   * el papel que la bóveda se da a sí misma; el viaje lo hace el camino local de
   * `remote.js`, sin proxio.
   *
   * Vive en memoria y NO se guarda como emparejamiento: este navegador no tiene «una bóveda
   * aparte», y fingirlo haría creer, por ejemplo, que lo suyo está respaldado en otro sitio.
   * Lo pone quien levanta la bóveda (`setSelfVault`) y lo quita al pararla.
   */
  /** @type {{ cert: any, proxy: string } | null} */
  let selfLink = null
  /** Lo que se espera a una bóveda elegida: una alojada dormida arranca antes de contestar. */
  const VAULT_WAKE_MS = 45000
  /** @type {(() => void) | null} */
  let selfLinkOff = null
  /** El enlace con el que administrar: el emparejamiento si lo hay, y si no, la bóveda local. */
  /** @returns {{ v: VaultLink, device: DeviceKey, self: boolean } | null} */
  const adminLink = () => {
    const v = loadVaultCert(); const device = loadVaultDevice()
    if (v?.cert && device) return { v, device, self: false }
    if (selfLink && publickeyJwkStr && masterKey()) {
      return {
        v: { cert: selfLink.cert, master: publickeyJwkStr, proxy: selfLink.proxy },
        device: { publickey: publickeyJwkStr, privateKey: masterKey(), ...(pageMachine ? { machine: pageMachine } : {}) },
        self: true
      }
    }
    return null
  }
  // DÓNDE CORRE ESTE APARATO (`machine.js`). Lo dice la PÁGINA al conectar (`setMachine`),
  // porque el iframe no ve si está dentro de una extensión o de la app nativa, y viaja con
  // cada pedido firmado a la bóveda para que su lista lo enseñe al día. Sin página que lo
  // diga (Node, un cliente viejo) no se manda nada: mejor ningún dato que uno equivocado.
  /** @type {{ kind: string, os: string, name: string } | null} */
  let pageMachine = null
  /** @returns {DeviceKey | null} */
  const loadVaultDevice = () => {
    const d = loadVaultDeviceKey()
    if (!d) return d
    // `encKey`: con la llave de cifrado del perfil se abren los avisos que la bóveda sella a este
    // aparato (la expulsión). No sale de aquí: es la CryptoKey, no el JWK.
    const mine = d.publickey === publickeyJwkStr && encKeypair?.privateKey ? { encKey: encKeypair.privateKey } : {}
    return { ...d, ...mine, ...(pageMachine ? { machine: pageMachine } : {}) }
  }
  /** @returns {DeviceKey | null} */
  const loadVaultDeviceKey = () => {
    try {
      const d = JSON.parse(kv.getItem(VAULT_DEVICE_STORAGE) || 'null')
      if (!d) return null
      // Marcador nuevo (o JWK legado que ES la llave del perfil): usar la CryptoKey
      // no extractable del perfil para firmar; nada de privadas en claro.
      if (d.useIdentityKey || (d.publickey === publickeyJwkStr && !d.privateJwk)) {
        return { publickey: publickeyJwkStr, privateKey: masterKey() }
      }
      // MIGRACIÓN: el emparejamiento viejo persistía la privada del perfil en
      // claro aquí. Si es la misma llave del perfil, reemplazar por el marcador
      // (borra el último JWK plano) y firmar con la CryptoKey.
      if (d.privateJwk && d.publickey === publickeyJwkStr) {
        kv.setItem(VAULT_DEVICE_STORAGE, JSON.stringify({ useIdentityKey: true, publickey: publickeyJwkStr }))
        return { publickey: publickeyJwkStr, privateKey: masterKey() }
      }
      return d // legado real (dispositivo con llave propia distinta)
    } catch (_) { return null }
  }

  // ----- ACTA DE PERFIL: qué llaves son de este perfil y qué puede hacer cada una -----
  // Diseño en `dotrino-vault/docs/acta-de-perfil.md`. Aquí solo se guarda, se lee y se
  // sella; las reglas (sellador único, seq/prev, no dejar el perfil sin firmante) viven en
  // `acta.js`, que es puro y está probado aparte.
  // ----- PERMISO POR ORIGEN: qué le concedió el usuario a cada aplicación -----
  //
  // `{ [grantKey]: { scopes: [...], at, lastUsed, onBehalfOf? } }`. Vive en el kv del
  // PERFIL, así que cambiar de perfil cambia lo concedido: lo que le diste a una aplicación
  // desde tu cuenta de trabajo no vale para la personal.
  //
  // LA CLAVE ES EL ORIGEN Y, SI PIDE POR OTRO, TAMBIÉN EN NOMBRE DE QUIÉN (dueño,
  // 2026-09-17). Hasta 0.92 era solo el origen, y todas las aplicaciones que entran por el
  // puente OIDC llegan desde el MISMO: `sso.dotrino.com`. Lo que el usuario le concedía a
  // una lo heredaban todas las demás sin que saliera el panel, y en «dónde se usó mi
  // identidad» se veían como una sola fila con el nombre de la última.
  //
  // Separar por `onBehalfOf` no le da a nadie más de lo que tenía: el nombre lo pone el
  // origen, así que un origen que mintiera solo conseguiría una concesión aparte —vacía—,
  // nunca la de otro origen. `|` no aparece en un origen, así que la clave no es ambigua.
  /** @param {string} origin @param {string | null | undefined} onBehalfOf @returns {string} */
  const grantKey = (origin, onBehalfOf) => onBehalfOf ? `${origin}|${onBehalfOf}` : origin
  /** @param {unknown} onBehalfOf @returns {string} */
  const behalfName = (onBehalfOf) => onBehalfOf ? String(onBehalfOf).slice(0, 60) : ''
  /** @returns {Record<string, { scopes: string[], at?: number, lastUsed?: number, onBehalfOf?: string }>} */
  const loadGrants = () => {
    /** @type {Record<string, any>} */
    let g
    try { g = JSON.parse(kv.getItem(GRANTS_STORAGE) || '{}') } catch (_) { return {} }
    // MIGRACIÓN DECLARADA (identity 0.93.0) — quitar después del 2026-10-17.
    // Una entrada guardada bajo el origen A SECAS pero con `onBehalfOf` es de antes de 0.93:
    // la compartían todas las aplicaciones del puente, así que no se puede atribuir a
    // ninguna. Se tira, y cada aplicación vuelve a preguntar — que es el lado seguro.
    for (const k of Object.keys(g)) if (!k.includes('|') && g[k]?.onBehalfOf) delete g[k]
    return g
  }
  /** @param {Record<string, any>} g */
  const saveGrants = (g) => { try { kv.setItem(GRANTS_STORAGE, JSON.stringify(g)) } catch (_) {} }
  /** Lo concedido a un origen (y a nombre de quién pide), hoy. */
  /** @param {string} key @returns {string[]} */
  const grantedTo = (key) => (loadGrants()[key]?.scopes) || []

  /** @returns {Acta | null} */
  const loadActa = () => { try { return JSON.parse(kv.getItem(ACTA_STORAGE) || 'null') } catch (_) { return null } }
  /** El acta guardada de OTRO perfil de este aparato (la del activo es `loadActa`). Dice a qué bóvedas sellarle. */
  /** @param {string} pid @returns {Acta | null} */
  const actaOfProfile = (pid) => {
    if (pid === currentPid) return loadActa()
    try { return JSON.parse(rawKv.getItem(`dotrino.identity.p.${pid}.acta`) || 'null') } catch (_) { return null }
  }
  /** @param {Acta} a */
  const saveActa = (a) => kv.setItem(ACTA_STORAGE, JSON.stringify(a))
  // VENTANA DE RETENCIÓN (§1.3): el master conserva las últimas actas para que un miembro
  // que estuvo apagado pueda comprobar el encadenamiento al volver. Un tercero no las
  // necesita —le basta el snapshot actual—, pero entre miembros hay que poder verificar
  // que la nueva desciende de la que uno tenía. Más viejo que la ventana ⇒ re-admitirse.
  const ACTA_WINDOW = 50
  /** @returns {Acta[]} */
  const loadHistory = () => { try { return JSON.parse(kv.getItem(ACTA_HISTORY_STORAGE) || '[]') || [] } catch (_) { return [] } }
  /**
   * LOS ESLABONES DE LA CADENA DE SELLADORES NO CADUCAN (dueño, 2026-08-31).
   *
   * El resto sí: la ventana existe para que un miembro que estuvo apagado compruebe el
   * encadenamiento al volver, y para eso las últimas bastan. Pero los eslabones donde
   * CAMBIÓ quién sella son otra cosa — son lo que deja a un EXTRAÑO anclar en el génesis
   * y saber que hablas tú. Si la poda se los lleva, nadie de fuera puede verificar nada
   * tuyo nunca más, y no hay forma de reconstruirlos.
   *
   * El comentario de la ventana decía «un tercero no las necesita, le basta el snapshot
   * actual». Era cierto mientras el ancla fuera una llave fija; dejó de serlo en cuanto
   * varias llaves pueden sellar.
   *
   * No crecen: solo suman al añadir o quitar una bóveda, que casi nunca pasa. Un usuario
   * normal guarda uno —el génesis— para siempre.
   */
  /** @param {Acta | null | undefined} acta */
  const pushHistory = (acta) => {
    if (!acta) return
    const h = loadHistory().filter((a) => a.seq !== acta.seq)
    h.push(acta)
    h.sort((a, b) => a.seq - b.seq)
    const ventana = h.slice(-ACTA_WINDOW)
    const enVentana = new Set(ventana.map((a) => a.seq))
    // El génesis cuenta siempre como eslabón: las actas anteriores a v5 no llevaban la
    // marca, y por eso la poda se llevó el génesis de las cuentas viejas.
    const eslabones = h.filter((a) => (a.sealerChanged || a.seq === 1) && !enVentana.has(a.seq))
    kv.setItem(ACTA_HISTORY_STORAGE, JSON.stringify([...eslabones, ...ventana].sort((a, b) => a.seq - b.seq)))
  }

  /**
   * La CADENA DE SELLADORES para mandarla con una firma: `[génesis, …cambios…, actual]`.
   * Es lo que un extraño necesita para anclar en el `profileId`, y es corta a propósito —
   * no lleva las actas de emparejar aparatos, que son casi todas.
   */
  /** @returns {Acta[]} */
  const sealerChain = () => {
    const cur = loadActa()
    if (!cur) return []
    // La vigente cuenta como parte del material aunque todavía no esté en la historia
    // (ahí entra al dejar de serlo). Sin esto, una cuenta recién creada devolvía [].
    const porSeq = new Map([...loadHistory(), cur].map((a) => [a.seq, a]))
    // SE SIGUEN LAS ANCLAS DESDE LA CABEZA (2026-10-27). Antes se juntaban todos los eslabones
    // guardados, y si faltaba uno —la #54 de Seyacat no entró en la historia del PC: adoptó una
    // posterior de un salto— el siguiente apuntaba a un acta que no estaba y la cadena entera
    // caía con `not-chained`: la bóveda alojada nueva no podía entrar. Siguiendo las anclas, la
    // cadena llega hasta donde encadena; y como la raíz vale si la firmó la llave del perfil
    // (`verifySealerChain`), un eslabón así basta. Si no la firmó, falla igual que antes, y se ve.
    const out = [cur]
    let node = cur
    while (node.sealerAnchor) {
      const prev = porSeq.get(node.sealerAnchor.seq)
      if (!prev) return out
      out.unshift(prev)
      node = prev
    }
    // Un acta sin ancla es de antes de v4/v5: lo que va antes se arma como siempre, con los
    // eslabones marcados y el génesis.
    const antes = [...porSeq.values()].filter((a) => a.seq < node.seq && (a.sealerChanged || a.seq === 1)).sort((a, b) => a.seq - b.seq)
    return [...antes, ...out]
  }

  /** @returns {import('./acta.js').RenounceRecord[]} */
  const loadRenounces = () => { try { return JSON.parse(kv.getItem(RENOUNCE_STORAGE) || '[]') || [] } catch (_) { return [] } }
  /** @param {import('./acta.js').RenounceRecord[]} l */
  const saveRenounces = (l) => kv.setItem(RENOUNCE_STORAGE, JSON.stringify(l))

  /** ¿Es ESTE dispositivo el master (el único que puede sellar)? */
  /**
   * ¿PUEDO SELLAR? Antes era «¿soy el master?» y miraba un campo. Con sellar convertido en
   * permiso, la pregunta correcta es esta — y su respuesta puede ser «sí» en más de un
   * aparato a la vez, que es justo el punto del multivault.
   */
  const amMaster = () => Acta.canSeal(loadActa(), publickeyJwkStr, loadRenounces())

  /**
   * Quien sella SOBRES (la bóveda) pone aquí una función que estrena una llave de sellado
   * y devuelve su pública. Se llama en cada acta, porque esa llave rota con el acta.
   * Un navegador no sella secretos: se queda en `null` y el acta no lleva llave.
   */
  /** @type {(() => Promise<string | null>) | null} */
  let sealKeyProvider = null

  /** Sella con la llave del perfil (CryptoKey, puede ser no extractable). */
  /** @param {Acta} acta */
  const seal = (acta) => Acta.sealActa({ acta, privateKey: masterKey() })

  /**
   * Aplica cambios, sella y guarda. Solo funciona si este dispositivo es el master: es la
   * regla 1 del modelo, y `applyChanges` la vuelve a comprobar por su cuenta.
   */
  /** @param {any} changes @returns {Promise<Acta>} */
  async function sealChanges (changes) {
    const acta = loadActa()
    if (!acta) throw new Error('this profile has no record yet')
    // LA LLAVE DE SELLADO ROTA CON EL ACTA (§8.9 de `secretos-sellados.md`): si quien usa
    // esta identidad sella secretos —la bóveda—, le pedimos una llave nueva para nombrarla
    // aquí. Si no hay proveedor, o falla, el acta sale igual con la llave de antes: no
    // admitir un aparato porque no se pudo estrenar una llave sería el peor de los canjes.
    let sealPub = null
    if (sealKeyProvider) {
      try { sealPub = await sealKeyProvider() } catch (_) { sealPub = null }
    }
    const next = await Acta.applyChanges(acta, changes, { by: publickeyJwkStr, sealPub })
    const sealed = await seal(next)
    pushHistory(acta) // la que deja de ser vigente entra en la ventana de retención
    saveActa(sealed)
    emitVault({ phase: 'acta', seq: sealed.seq, sealedBy: sealed.sealedBy })
    return sealed
  }

  /**
   * Si el perfil todavía no tiene acta, la crea: un miembro (esta llave), que es el master,
   * con todas las capacidades. `profileId` = la pubkey de este perfil → el perfil se llama
   * como la identidad que el usuario ya tenía, así que no hay nada que migrar.
   */
  /** @param {string} [label] @returns {Promise<Acta>} */
  async function ensureActa (label = '') {
    if (loadActa()) return /** @type {Acta} */ (loadActa())
    const base = Acta.genesisActa({
      pub: publickeyJwkStr, encPub: encPublickeyJwkStr, label: label || me?.nickname || ''
    })
    // La primera generación de la clave de contenido va DENTRO del acta de génesis, no en
    // un cambio aparte: un perfil recién nacido está en `seq 1`, no en `seq 2`.
    try {
      const { generation } = await Content.makeGeneration({ members: base.members, gen: 1 })
      base.keyring = [generation]
    } catch (e) { console.warn('[identity] could not create the content key:', /** @type {any} */ (e).message) }
    const genesis = await seal(base)
    saveActa(genesis)
    // EL GÉNESIS VA A LA HISTORIA DESDE EL PRIMER DÍA. Es el ancla de la cadena de
    // selladores —el único eslabón autofirmado por la llave que da nombre al perfil— y
    // sin él nadie de fuera puede verificar nada de esta cuenta, nunca. Antes solo se
    // guardaba lo que DEJABA de ser vigente, así que una cuenta que nunca cambió su acta
    // no tenía génesis guardado y su cadena salía vacía.
    pushHistory(genesis)
    return /** @type {Acta} */ (loadActa())
  }

  // ----- CLAVE DE CONTENIDO del perfil (para que todos tus dispositivos lean lo mismo) -----
  // Las llaves de FIRMA no se mueven nunca; la de CONTENIDO se comparte por diseño,
  // envuelta a la llave de cifrado de cada miembro (ver content.js).

  /** Mi copia de la clave de contenido vigente, o null si aún no me la han envuelto. */
  const myCek = () => Content.myContentKey({
    keyring: loadActa()?.keyring, myPub: publickeyJwkStr, myEncPrivateKey: encKeypair.privateKey
  })

  /**
   * QUITAR UN APARATO, entero y de una vez.
   *
   * Esto era media operación repetida en dos sitios, y cada mitad fallaba a su manera:
   * la consola web sacaba al miembro del acta pero le dejaba los certificados vivos
   * (seguía pudiendo entrar y firmar), y la pantalla del PC le retiraba los
   * certificados pero lo dejaba dentro del acta (seguía apareciendo en la lista de la
   * web, «un dispositivo que en la bóveda ya no existe»). Las dos caras del mismo acto
   * van juntas o no van:
   *
   *   1. fuera del acta   → deja de ser miembro y deja de figurar en ninguna lista;
   *   2. fuera los papeles → ningún certificado suyo sirve ya para entrar;
   *   3. clave nueva      → no podrá abrir el contenido NUEVO. Lo que ya leyó no
   *      vuelve: eso no se puede deshacer y no se promete.
   */
  /** @param {string} pub */
  async function removeDevice (pub) {
    if (!pub || typeof pub !== 'string') throw new Error('pub (device pubkey) required')
    // Si no es miembro (papeles de antes de que existiera el acta), no es un error: se
    // le quitan igual los certificados, que es lo que de verdad le abría la puerta.
    // Sin acta esto lanza (`TypeError`), igual que siempre: no hay de dónde quitar a nadie.
    const isMember = (/** @type {Acta} */ (loadActa()).members || []).some((m) => m.pub === pub)
    const acta = isMember ? await sealChanges([{ op: 'remove', pub }]) : /** @type {Acta} */ (loadActa())
    const nonces = revokePriorCertsFor(pub, null)
    /** @type {{ gen: number, sinLlave: Array<string | undefined> } | null} */
    let rotated = null
    try { rotated = await rotateCek() } catch (_) {}
    return { ok: true, seq: acta.seq, nonces, rotated, revokedAt: Date.now() }
  }

  /** Rota la clave: generación nueva envuelta SOLO a los miembros actuales. */
  async function rotateCek () {
    const acta = /** @type {Acta} */ (loadActa())
    const gen = ((acta.keyring || []).at(-1)?.gen || 0) + 1
    const { generation, sinLlave } = await Content.makeGeneration({ members: acta.members, gen })
    await sealChanges([{ op: 'keyring', generation }])
    return { gen, sinLlave }
  }

  /**
   * LOS APARATOS MUERTOS SALEN DEL ACTA al abrir la bóveda (dueño, 2026-09-22: *«si se abre
   * el vault y hay un aparato expirado debe quitarlo del acta en una nueva acta»*).
   *
   * Muerto es un aparato cuyo papel no tiene vuelta atrás: todos los certificados que ESTA
   * bóveda le dio son del modelo viejo (sin `seq`), que ya no vale desde que se retiró su
   * repliegue (2026-10-01). Renovar tampoco lo salva: la renovación
   * viaja firmada con ese mismo papel, y la bóveda lo rechaza (`unauthorized: expired`).
   * Hasta ahora se quedaban en el acta para siempre, como miembros que nadie podía usar.
   *
   * Lo que NO se toca, porque no hay datos para juzgarlo:
   *   · un miembro sin certificados de esta bóveda (se los pudo dar otra);
   *   · esta misma llave.
   *
   * Todo sale en UNA acta: las bajas y la clave de contenido nueva van en el mismo sello,
   * así que la bajada de `seq` es una y no una por aparato. Solo con la maestra en memoria:
   * cerrada no firma nada (`CLAUDE.md`, «la maestra tiene dos trabajos»), y cambiar el acta
   * al abrir es justo uno de ellos.
   */
  /** @param {number} [now] */
  async function pruneExpiredDevices (now = Date.now()) {
    if (!keypair?.privateKey) return { removed: [], seq: null }
    const acta = loadActa()
    if (!acta) return { removed: [], seq: null }
    const store = loadDelegations(); const rev = loadRevocations()
    /** @type {Map<string, any[]>} */
    const porSub = new Map()
    for (const d of Object.values(store)) {
      if (!d?.sub || d.revokedAt || rev[d.nonce]) continue
      let lista = porSub.get(d.sub)
      if (!lista) { lista = []; porSub.set(d.sub, lista) }
      lista.push(d)
    }
    /** @param {any} d */
    const muerto = (d) => typeof d.seq !== 'number'
    const muertos = [...porSub]
      .filter(([sub, ds]) => sub !== publickeyJwkStr && ds.every(muerto))
      .map(([sub, ds]) => ({ pub: sub, label: ds[0]?.label || '' }))
    if (!muertos.length) return { removed: [], seq: acta.seq }

    const fuera = new Set(muertos.map((m) => m.pub))
    const miembros = (acta.members || []).filter((m) => fuera.has(m.pub)).map((m) => m.pub)
    let seq = acta.seq
    if (miembros.length) {
      // La clave de contenido rota en la misma acta: quien sale no se lleva lo que venga.
      const quedan = acta.members.filter((m) => !fuera.has(m.pub))
      const gen = ((acta.keyring || []).at(-1)?.gen || 0) + 1
      const { generation } = await Content.makeGeneration({ members: quedan, gen })
      const sealed = await sealChanges([
        ...miembros.map((pub) => ({ op: 'remove', pub })),
        { op: 'keyring', generation },
      ])
      seq = sealed.seq
    }
    for (const { pub } of muertos) revokePriorCertsFor(pub, null)
    return { removed: muertos, seq }
  }

  /**
   * LA CLAVE DE CONTENIDO PARA TODOS LOS DE AHORA, al abrir. Regenerar los sobres es uno de
   * los dos trabajos de la maestra, y abrir es su momento.
   *
   * Un miembro podía quedarse sin envoltura para siempre: `admitMember` solo envuelve si el
   * que entra trae su llave de cifrado y si quien admite tiene la clave, y nada lo
   * completaba después. Le pasó a la segunda bóveda de una cuenta (2026-10-27): entró sin
   * envoltura y no podía cifrar ni la lista de variables que pide la consola.
   *
   * Dos cosas, en UNA acta:
   *   · si el acta no tiene MI llave de cifrado (o tiene otra), la nombro: sin ella nadie
   *     me puede envolver la clave;
   *   · si tengo la clave vigente, la envuelvo a cada miembro con llave de cifrado que no
   *     la tenga.
   */
  async function completeKeyring () {
    if (!keypair?.privateKey) return { named: false, wrapped: [], seq: null }
    const acta = loadActa()
    if (!acta) return { named: false, wrapped: [], seq: null }
    const changes = []
    const self = (acta.members || []).find((m) => m.pub === publickeyJwkStr)
    const named = !!self && self.encPub !== encPublickeyJwkStr
    if (named) changes.push({ op: 'encpub', pub: publickeyJwkStr, encPub: encPublickeyJwkStr })
    const wrapped = []
    const mine = await myCek()
    const last = (acta.keyring || []).at(-1)
    if (mine && last && mine.gen === last.gen) {
      for (const m of acta.members || []) {
        if (!m.encPub || m.pub === publickeyJwkStr || last.wraps?.[m.pub]) continue
        changes.push({ op: 'wrap', gen: mine.gen, pub: m.pub, wrap: await Content.wrapForMember({ cek: mine.cek, memberEncPub: m.encPub }) })
        wrapped.push(m.pub)
      }
    }
    if (!changes.length) return { named: false, wrapped: [], seq: acta.seq }
    const sealed = await sealChanges(changes)
    return { named, wrapped, seq: sealed.seq }
  }

  // ----- ENTRAR CON USUARIO Y CONTRASEÑA (`temporary-access.md` §3.4) -----
  //
  // Lo que llega de `@dotrino/vault/login-client` es un APARATO entero: sus dos llaves
  // privadas, el papel que firmó la bóveda y el acta. Aquí se le da sitio en este navegador
  // como una cuenta más, y desde ese momento este navegador ES ese aparato: firma con su
  // llave y lo que puede lo dice el acta, igual que una máquina enrolada.
  //
  // No se parece a `createProfile` en lo importante: ahí nace una llave nueva, aquí se
  // ADOPTA una que ya existe y ya está en el acta. Por eso las llaves se escriben ANTES de
  // abrir la cuenta — si se abriera primero, `loadOrCreateKeypair` estrenaría una llave que
  // esa cuenta no reconoce y el aparato quedaría fuera de su propio perfil.

  /** Lo que quedó anotado de un inicio de sesión con contraseña, para cerrarlo o enseñarlo. */
  /** @param {string} pid @returns {Record<string, any> | null} */
  const loginMetaOf = (pid) => {
    try {
      const raw = pid === currentPid
        ? kv.getItem(LOGIN_STORAGE)
        : rawKv.getItem(`dotrino.identity.p.${pid}.login`)
      return raw ? JSON.parse(raw) : null
    } catch (_) { return null }
  }

  const deviceIdDe = keyLabel

  /**
   * @param {any} entrada  lo que devuelve `loginWithPassword` del pilar (lo comprueba esta función)
   * @param {{ remember?: boolean, proxy?: string | null }} [opts]  `remember: false` = cuenta VOLÁTIL (se va con la pestaña)
   */
  async function adoptLogin (entrada, { remember = false, proxy = null } = {}) {
    // LO MÍNIMO QUE ESTA CASA TIENE QUE COMPROBAR ANTES DE ADOPTAR NADA. Quien entró ya
    // verificó la conversación entera (OPAQUE, la dirección, el papel); esto es otra cosa y
    // es suya: que la llave que se va a instalar SEA de esta cuenta. Sin ello, el navegador
    // se quedaría con una identidad que ningún acta reconoce — y sin forma de notarlo.
    const v = await Acta.verifyActa({ acta: entrada?.acta })
    if (!v.ok) throw Object.assign(new Error('the account record does not verify: ' + v.reason), { code: 'bad-record' })
    if (!(entrada.acta.members || []).some((/** @type {any} */ m) => m?.pub === entrada.publickey)) {
      throw Object.assign(new Error('that key is not a member of the account record'), { code: 'not-a-member' })
    }

    const pid = 'p' + crypto.randomUUID().slice(0, 8)
    const veniaDe = currentPid
    if (!remember) {
      volatilePids.add(pid)
      try { sessionKv?.setItem(VOLATILE_CLAIM, pid) } catch (_) {}
      keepBeating(pid)   // mientras esta pestaña viva, nadie la barre
    }
    currentPid = pid     // desde aquí, `kv` escribe en el namespace de la cuenta nueva

    try {
      // Las públicas se toman TAL CUAL las escribe el acta: es la cadena exacta con la que
      // esa llave es miembro, y una que se re-serialice distinta deja de coincidir.
      //
      // `key_ops` se quita: dice para qué la generó QUIEN la creó (la llave de cifrado nace
      // con `deriveBits` a secas), y aquí hace falta además `deriveKey`. Es lo mismo que ya
      // se hace al generar una propia — quién puede hacer qué con esta llave lo decide esta
      // casa, no una etiqueta que viajó dentro del paquete.
      /** @param {JsonWebKey} jwk @returns {JsonWebKey} */
      const sinTopes = (jwk) => { const { key_ops: _o, ...resto } = jwk || {}; return resto }
      if (keyStore?.importPair) {
        // DENTRO DE UNA APP NATIVA: la llave que entrega la bóveda la guarda la app (cifrada
        // con una llave del chip) y firma ella. Van las dos mitades juntas, bajo un mismo id.
        // Si la bóveda no entrega llave de cifrado, la app estrena una (como hace el navegador).
        const traeEnc = !!(entrada.keys.enc && entrada.encPublickey)
        await keyStore.importPair({
          sign: { name: _scoped(KEY_STORAGE), privateJwk: sinTopes(entrada.keys.sign), publickey: entrada.publickey },
          enc: { name: _scoped(ENC_KEY_STORAGE), privateJwk: traeEnc ? sinTopes(entrada.keys.enc) : null, publickey: traeEnc ? entrada.encPublickey : null }
        })
        kv.removeItem(KEY_STORAGE); kv.removeItem(ENC_KEY_STORAGE)
      } else {
        await adoptJwkPair('sign', KEY_STORAGE, sinTopes(entrada.keys.sign), JSON.parse(entrada.publickey))
        if (entrada.keys.enc && entrada.encPublickey) {
          await adoptJwkPair('enc', ENC_KEY_STORAGE, sinTopes(entrada.keys.enc), JSON.parse(entrada.encPublickey))
        }
      }
      saveActa(entrada.acta)
      kv.setItem(ACTA_HISTORY_STORAGE, '[]')
      kv.setItem(VAULT_DEVICE_STORAGE, JSON.stringify({ useIdentityKey: true, publickey: entrada.publickey }))
      kv.setItem(VAULT_CERT_STORAGE, JSON.stringify({
        cert: entrada.cert, master: entrada.iss, proxy: proxy || DEFAULT_PROXY,
        deviceId: await deviceIdDe(entrada.publickey), pairedAt: Date.now()
      }))
      kv.setItem(LOGIN_STORAGE, JSON.stringify({
        user: entrada.user, address: entrada.address, code: entrada.code, sid: entrada.sid,
        vault: entrada.iss, proxy: proxy || DEFAULT_PROXY, volatile: !remember, at: Date.now()
      }))

      await openProfileInMemory(pid)   // carga las llaves recién adoptadas; no estrena ninguna
      if (publickeyJwkStr !== entrada.publickey) {
        throw Object.assign(new Error('the adopted key is not the one the record names'), { code: 'bad-keys' })
      }
      me = { publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr, nickname: entrada.user }
      saveMe(me)
      const list = loadProfiles()
      list.push({ id: pid, name: entrada.user, pubkey: publickeyJwkStr })
      saveProfiles(list)
      emitVault({ phase: 'login', address: entrada.address, volatile: !remember })
      // En una app nativa, la cuenta pasa también a su pantalla de Pedidos, con el mismo papel
      // (como al emparejar). Si la app no la guarda, se dice: la entrada en sí ya está hecha.
      if (keypair?.privateKey?.external) {
        keypair.privateKey.paired({
          cert: entrada.cert, vault: entrada.iss, proxy: proxy || DEFAULT_PROXY,
          deviceId: await deviceIdDe(entrada.publickey),
          name: entrada.acta?.name || entrada.address, profileId: entrada.acta?.profileId || null
        }).then(
          () => emitVault({ phase: 'native-account', ok: true }),
          (/** @type {any} */ e) => { console.warn('[identity] the phone did not save the account: ' + e.message); emitVault({ phase: 'native-account', ok: false, code: e.code || 'native-error', reason: e.message }) }
        )
      }
      return { id: pid, name: entrada.user, address: entrada.address, user: entrada.user, sid: entrada.sid, volatile: !remember }
    } catch (e) {
      // NADA DE MEDIAS CUENTAS: si algo falla, no se queda una identidad a medio adoptar en
      // este navegador. Se deshace y se vuelve a donde estabas.
      try { await purgeProfile(pid) } catch (_) {}
      forgetVolatile(pid)
      if (veniaDe && loadProfiles().some((x) => x.id === veniaDe)) await openProfileInMemory(veniaDe)
      throw e
    }
  }

  /** Deja de tener por nuestra una cuenta de paso: ni en la lista, ni reclamada, ni latiendo. */
  /** @param {string} pid */
  function forgetVolatile (pid) {
    volatilePids.delete(pid)
    volatileProfiles = volatileProfiles.filter((x) => x.id !== pid)
    const m = loadVolatile()
    if (m[pid]) { delete m[pid]; saveVolatile(m) }
    try { if (sessionKv?.getItem(VOLATILE_CLAIM) === pid) /** @type {Kv} */ (sessionKv).removeItem(VOLATILE_CLAIM) } catch (_) {}
    if (volatileBeat) { clearInterval(volatileBeat); volatileBeat = null }
  }

  /** Borra una cuenta de paso —con sus llaves— y vuelve a la que este navegador tenía. */
  /** @param {string} pid */
  async function dropVolatile (pid) {
    forgetVolatile(pid)
    await purgeProfile(pid)
    const list = loadProfiles()
    const back = hostKv.getItem(CURRENT_STORAGE)
    const destino = list.find((x) => x.id === back) || list[0]
    if (destino) await openProfileInMemory(destino.id)
    return { ok: true, current: destino?.id || null }
  }

  /**
   * SALIR: se le dice a la bóveda que suelte la plaza y se borra la cuenta de aquí.
   *
   * Avisar es «mejor esfuerzo» —con la bóveda apagada, salir de este equipo no puede quedarse
   * colgado esperándola—, pero borrar la cuenta de este navegador no lo es: eso pasa siempre.
   * La plaza que quede abierta allí se cierra desde la consola, y así está dicho en el diseño.
   */
  /** @param {Record<string, any> | null} meta @returns {Promise<Record<string, any>>} */
  async function closeLoginOn (meta) {
    if (!meta?.user || !meta?.sid) return { ok: false, reason: 'no-login' }
    let client = null
    try {
      const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
      const { closeLogin } = await import(/* @vite-ignore */ `${PILAR_VAULT}/login-client`)
      const { vaultChannel } = await import(/* @vite-ignore */ `${PILAR_VAULT}/password-logins`)
      client = new WebSocketProxyClient({ url: meta.proxy || DEFAULT_PROXY, enableWebRTC: false, autoReconnect: false, inbox: false })
      await client.connect()
      // El token de la bóveda cambia con cada reconexión suya, así que se vuelve a mirar el
      // canal en vez de guardarlo: el de hace una hora ya no es de nadie.
      for (const token of await client.list(vaultChannel(meta.code))) {
        const r = await closeLogin({
          transport: client, token, user: meta.user, sid: meta.sid,
          publickey: publickeyJwkStr, privateKey: keypair?.privateKey
        })
        if (r.ok) return r
      }
      return { ok: false, reason: 'no-vault' }
    } catch (e) {
      return { ok: false, reason: /** @type {any} */ (e)?.code || 'no-answer' }
    } finally { try { /** @type {any} */ (client)?.close() } catch (_) {} }
  }

  /**
   * UNIRSE a la cuenta de la bóveda con la que te acabas de emparejar (camino B de
   * `dotrino-vault/docs/vinculacion-de-cuentas.md`). NO es adoptar una versión nueva de TU
   * acta: es que ESTA llave pase a ser de OTRA cuenta, y por lo tanto **deja de tener la
   * suya**.
   *
   * Por eso solo procede sobre un perfil que **nació para esto** (`createProfile({ forVault:
   * true })`). Sin la marca no se une: se devuelve el conflicto para que la consola ofrezca
   * crear una cuenta nueva, y **no se escribe nada**.
   *
   * Antes bastaba con ser el único miembro del acta propia, y entonces se sobrescribía el
   * acta sin preguntar: una cuenta con su contenido pasaba a colgar de otra en silencio —
   * justo la fusión de cuentas que el modelo prohíbe (§4). Eso se acabó.
   */
  /** @param {any} candidate */
  async function joinProfile (candidate) {
    const v = await Acta.verifyActa({ acta: candidate })
    if (!v.ok) return { joined: false, reason: 'invalid-record:' + v.reason }
    if (!candidate.members.some((/** @type {any} */ m) => m.pub === publickeyJwkStr)) {
      return { joined: false, reason: 'not-a-member' }
    }
    const current = loadActa()

    // Misma cuenta: no es unirse, es ponerse al día. Va por las reglas de adopción (§2.4.1).
    if (current && current.profileId === candidate.profileId) {
      const r = await adoptActa(candidate)
      return { joined: r.adopted, reason: r.reason, profileId: candidate.profileId, seq: r.seq }
    }

    if (current && !isPendingJoin()) {
      return {
        joined: false,
        reason: 'profile-has-data',
        profileId: current.profileId,
        seq: current.seq,
        members: current.members.length
      }
    }

    saveActa(candidate)
    // El historial era de la cuenta anterior y no encadena con esta. La que se abandona es
    // siempre una génesis recién nacida (lo garantiza la marca), así que no hay nada que
    // retener; guardarla aquí solo mezclaría dos cuentas en la misma ventana (§1.3).
    kv.setItem(ACTA_HISTORY_STORAGE, '[]')
    clearPendingJoin()
    emitVault({ phase: 'acta', seq: candidate.seq, sealedBy: candidate.sealedBy, joined: true })
    return { joined: true, profileId: candidate.profileId, seq: candidate.seq }
  }

  /**
   * El emparejamiento propiamente dicho: con la cuenta ya decidida (`vaultPair`), genera el
   * cert contra la bóveda y entra a su cuenta. Aparte para que la decisión de CUÁL cuenta y
   * el deshacerla si esto falla vivan juntos arriba, y aquí solo quede el trámite.
   */
  /**
   * @param {{ qr: any, label?: string, machine?: any, account?: string | null, requireCaps?: string[] | null }} args
   */
  async function pairWithVault ({ qr, label = '', machine = undefined, account = null, requireCaps = null }) {
    // Usa la PROPIA llave de identidad de este navegador como dispositivo: el cert delega
    // TU identidad (P) desde la maestra M → una sola identidad (signData/identify/cert = P).
    // La privada es la CryptoKey del perfil (no extractable): se pasa como `privateKey`
    // y NO se persiste ningún JWK del dispositivo (marcador useIdentityKey).
    const device = { publickey: publickeyJwkStr, privateKey: masterKey() }
    // Si esta identidad ya existía por su cuenta, se lleva un certificado de continuidad
    // firmado por ella misma: es el puente para que su reputación previa siga contando.
    // Solo si esta llave tenía vida propia. Una recién creada para adoptar (camino B) no
    // tiene pasado que salvar: mandarle un puente de continuidad sería puro ruido.
    const mine = loadActa()
    const continuity = (mine && mine.members.length === 1 && !isPendingJoin())
      ? await Acta.makeContinuity({ member: publickeyJwkStr, from: mine.profileId, privateKey: masterKey() })
      : null
    const res = await remoteEnroll({ qr, device, continuity, encPub: encPublickeyJwkStr, label: label || me?.nickname || '', machine: machine === undefined && pageMachine ? pageMachine : machine, account, requireCaps, onChallenge: (c) => emitVault({ phase: 'challenge', deviceId: c.deviceId, code: c.code }) })
    kv.setItem(VAULT_DEVICE_STORAGE, JSON.stringify({ useIdentityKey: true, publickey: publickeyJwkStr }))
    kv.setItem(VAULT_CERT_STORAGE, JSON.stringify({ cert: res.cert, master: res.master, proxy: res.proxy, deviceId: res.deviceId, pairedAt: Date.now() }))
    // Conectarse a una bóveda es ENTRAR A SU CUENTA: el acta viene con el cert.
    const unido = res.acta ? await joinProfile(res.acta) : { joined: false, reason: 'no-record' }
    emitVault({ phase: 'paired', deviceId: res.deviceId, master: res.master, join: unido })
    // LA LLAVE ES DEL CHIP DEL TELÉFONO (app de Android): la app guarda la cuenta para su
    // pantalla nativa de Pedidos, con el MISMO papel. Así el teléfono es un solo aparato en
    // el acta. Si la app no la guarda, se dice: el emparejamiento en sí ya está hecho.
    if (keypair?.privateKey?.external) {
      keypair.privateKey.paired({
        cert: res.cert, vault: res.master, proxy: res.proxy, deviceId: res.deviceId,
        name: res.account || res.acta?.name || '', profileId: res.acta?.profileId || null
      }).then(
        () => emitVault({ phase: 'native-account', ok: true }),
        (/** @type {any} */ e) => { console.warn('[identity] the phone did not save the account: ' + e.message); emitVault({ phase: 'native-account', ok: false, code: e.code || 'native-error', reason: e.message }) }
      )
    }
    pullProfileFromVault() // adoptar el perfil que ya viva en el vault (si hay)
    return { ok: true, deviceId: res.deviceId, master: res.master, seq: res.cert.seq, scope: res.cert.scope, join: unido }
  }

  /**
   * Adopta un acta que llega de otro miembro, si gana según §2.4.1 (seq mayor que encadene,
   * o el traspaso a igual seq). Nunca retrocede.
   */
  /**
   * Adopta una CADENA de actas, una a una. Es lo que permite ponerse al día tras estar
   * apagado sin bajar la guardia: cada eslabón se comprueba contra el anterior en vez de
   * aceptar un salto a ciegas.
   */
  /**
   * RELLENAR LOS HUECOS DEL HISTORIAL con actas que trae otro (2026-10-27). Cada acta nombra a
   * la anterior por su hash (`prev`), así que una que falta se puede aceptar sin fiarse de quien
   * la manda: entra solo si su hash es el `prev` de la siguiente que ya tengo, y se baja eslabón
   * a eslabón desde las que conozco. Nunca cambia la vigente: solo completa lo que hay detrás.
   */
  /** @param {any} actas */
  async function fillHistoryNow (actas) {
    const cur = loadActa()
    if (!cur || !Array.isArray(actas) || !actas.length) return { added: 0 }
    const known = new Map([...loadHistory(), cur].map((a) => [a.seq, a]))
    /** @type {Map<number, any>} */
    const offered = new Map(actas.filter((/** @type {any} */ a) => a && a.profileId === cur.profileId && typeof a.seq === 'number').map((/** @type {any} */ a) => [a.seq, a]))
    let added = 0
    for (const s of [...known.keys()].sort((a, b) => b - a)) {
      let node = known.get(s)
      while (node && node.seq > 1 && node.prev && !known.has(node.seq - 1)) {
        const c = offered.get(node.seq - 1)
        if (!c || await Acta.actaHash(c) !== node.prev) break
        if (!(await Acta.verifyActa({ acta: c, expectedProfileId: cur.profileId })).ok) break
        pushHistory(c)
        known.set(c.seq, c)
        added++
        node = c
      }
    }
    return { added }
  }
  /** @param {any} actas */
  function fillHistory (actas) {
    const run = adoptQueue.then(() => fillHistoryNow(actas))
    adoptQueue = run.catch(() => {})
    return run
  }

  /** @param {any} chain */
  async function adoptChain (chain) {
    /** @type {any} */
    let last = null
    for (const a of [...(chain || [])].sort((x, y) => x.seq - y.seq)) {
      const r = await adoptActa(a)
      if (r.adopted) last = r
    }
    return last || { adopted: false, reason: 'nothing-to-adopt', seq: loadActa()?.seq ?? null }
  }

  /**
   * SI EL ACTA NUEVA YA NO ME NOMBRA, ME BORRO. Sin botón y sin preguntar.
   *
   * El acta manda —es quien dice de quién es el perfil— y viene FIRMADA por el master, así
   * que enterarse por ella es tan bueno como el aviso de expulsión: no hay wipe-DoS que
   * valga, porque un tercero no puede fabricar un acta sellada. Antes solo se hacía caso al
   * aviso, que es un mensaje suelto: si se perdía —el aparato apagado, la cola del proxy
   * dura 24 h— el aparato se quedaba enseñando para siempre una cuenta de la que ya lo
   * habían echado, aunque la propia acta que acababa de recibir dijera lo contrario.
   */
  // EN FILA, UNA DETRÁS DE OTRA. Leer el acta, comprobar la candidata (asíncrono) y guardarla
  // no puede intercalarse: el 2026-10-26 la bóveda de Lambda recibió la #60 y la #59 a la vez
  // estando en la #58, las dos se compararon contra la #58, y la #59 se guardó DESPUÉS — el acta
  // retrocedió y los aparatos con papel de la #60 recibían «stale-record». Con la fila, la
  // segunda se compara contra lo que dejó la primera, y una más vieja se rechaza.
  /** @type {Promise<unknown>} */
  let adoptQueue = Promise.resolve()
  /** @param {any} candidate */
  function adoptActa (candidate) {
    const run = adoptQueue.then(() => adoptActaNow(candidate))
    adoptQueue = run.catch(() => {})
    return run
  }

  /** @param {any} candidate */
  async function adoptActaNow (candidate) {
    const current = loadActa()
    const r = await Acta.canAdopt({ candidate, current })
    if (!r.adopt) return { adopted: false, reason: r.reason, seq: current?.seq ?? null }
    // LA QUE DEJA DE SER VIGENTE ENTRA EN EL HISTORIAL, igual que al sellar (2026-10-27). Sin
    // esto, una bóveda que adopta lo que sella su hermana pierde las suyas: el PC selló la #75
    // (entra la Nube), adoptó la #76 y la #77 de ella, y se quedó sin la #75 ni la #76. Un
    // aparato en la #74 ya no podía llegar a la #77: se la mandaba sola, sellada por alguien
    // que la #74 no conoce, y la rechazaba sin decir nada.
    pushHistory(current)
    return installActa(candidate, r.reason)
  }

  /** Guarda la que gana y mira si este aparato sigue dentro (común a las dos formas de adoptar). */
  /** @param {Acta} candidate @param {string} reason */
  function installActa (candidate, reason) {
    saveActa(candidate)
    emitVault({ phase: 'acta', seq: candidate.seq, sealedBy: candidate.sealedBy, adopted: reason })
    const sigoDentro = (candidate.members || []).some((m) => m?.pub === publickeyJwkStr)
    if (!sigoDentro) {
      console.warn('[identity] the new record no longer lists this device: removing the account')
      wipeVaultLink()
      return { adopted: true, expelled: true, reason, seq: candidate.seq }
    }
    return { adopted: true, reason, seq: candidate.seq }
  }

  /**
   * PONERSE AL DÍA POR LA CADENA DE SELLADORAS (2026-10-27). La cadena corta (las actas de
   * detrás) solo la puede dar una bóveda que guarde la que tiene el aparato, y una que entró en
   * la cuenta más tarde no la tiene: la Nube entró en la #75 y al navegador en la #74 solo le
   * podía mandar la #77, sellada por alguien que la #74 no conoce. Se quedaba atascado para
   * siempre, y de ahí no salía solo.
   *
   * La cadena de selladoras viaja en cada respuesta y basta, sin las actas de en medio:
   *   · el primer eslabón por encima de la mía se adopta por las reglas de siempre
   *     (`canAdopt`: lo selló alguien a quien MI acta deja sellar);
   *   · cada siguiente, si lo selló alguien a quien el eslabón anterior dejaba sellar, y
   *     anclado a él cuando trae ancla.
   * Así toda la autoridad nace en el acta que ya tengo: una rama ajena no entra.
   */
  /** @param {any} sealerChain */
  async function adoptSealerChainNow (sealerChain) {
    const current = loadActa()
    if (!current) return { adopted: false, reason: 'no-current-record', seq: null }
    const r = await Acta.canAdoptBySealerChain({ chain: sealerChain, current })
    if (!r.adopt) return { adopted: false, reason: r.reason, seq: current.seq }
    const links = r.links
    pushHistory(current)
    for (const a of links.slice(0, -1)) pushHistory(a)
    return installActa(links[links.length - 1], 'sealer-chain')
  }
  /** @param {any} sealerChain */
  function adoptSealerChain (sealerChain) {
    const run = adoptQueue.then(() => adoptSealerChainNow(sealerChain))
    adoptQueue = run.catch(() => {})
    return run
  }

  // ----- renovación AUTOMÁTICA del cert (sin QR ni aprobación) -----
  // Con el cert aún vigente y quedando <15 días, cualquier uso del vault dispara en
  // segundo plano un `vault.renew`: el vault firma un cert fresco (30 días) para la
  // misma sub-clave y scope. Mientras uses el ecosistema ~1 vez al mes, nunca vence.
  // Un cert YA vencido o revocado no puede renovarse (ahí sí, re-emparejar).
  // Ya no hay ventana de caducidad: el papel no vence. Lo único que obliga a pedir uno
  // nuevo es que el ACTA diga algo distinto de lo que lleva escrito.
  /** Rechazos de la bóveda que se arreglan con un papel nuevo (el mismo juego que la app nativa). */
  const PAPER_REASONS = new Set(['scope', 'stale-record', 'untrusted-issuer', 'expired', 'legacy-cert-retired', 'no-record'])
  const RENEW_RETRY_MS = 60 * 60 * 1000 // si falla (vault apagado), no insistir >1 vez/hora
  let renewLastTry = 0
  /**
   * ¿El cert se quedó atrás respecto del ACTA? El acta es la política (lo que el dueño
   * decidió); el cert es su reflejo, y solo se refresca al renovar. Sin esta comprobación,
   * un permiso concedido después de emparejar tardaba en llegar lo que tardara el cert en
   * acercarse a su caducidad: hasta 30 días. En la práctica, dar «administra» y no ver
   * NUNCA aparecer la consola remota.
   */
  function certDesfasadoDelActa () {
    try {
      const v = loadVaultCert(); const acta = loadActa()
      if (!v?.cert || !acta) return false
      const debeTener = Acta.memberScopes(acta, publickeyJwkStr)
      if (!debeTener.length) return false           // ya no soy miembro: renovar no toca
      const tiene = new Set(v.cert.scope || [])
      return debeTener.length !== tiene.size || debeTener.some((s) => !tiene.has(s))
    } catch (_) { return false }
  }

  function maybeRenewVaultCert () {
    try {
      const v = loadVaultCert(); const device = loadVaultDevice()
      if (!v?.cert || !device) return
      const now = Date.now()
      // UN SOLO MOTIVO: que el acta diga algo distinto de lo que lleva el papel. El otro
      // —«se acerca su fin»— era el que obligaba a la bóveda a firmar sola cada mes, y con
      // él se va la última razón por la que la maestra tenía que estar disponible sin nadie
      // delante. Renovar pasa a ocurrir justo cuando ya hay una selladora abierta, porque
      // cambiar el acta ES tenerla abierta.
      if (!certDesfasadoDelActa()) return
      if (now - renewLastTry < RENEW_RETRY_MS) return
      renovarCert().catch(() => {}) // best-effort: el cert vigente sigue sirviendo mientras tanto
    } catch (_) {}
  }

  /** Pide un cert fresco y lo guarda. Devuelve promesa para poder ESPERARLO cuando hace falta. */
  async function renovarCert () {
    const v = loadVaultCert(); const device = loadVaultDevice()
    if (!v?.cert || !device) return null
    renewLastTry = Date.now()
    const { cert } = await remoteRenew({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, onRevoked: wipeVaultLink })
    kv.setItem(VAULT_CERT_STORAGE, JSON.stringify({ ...v, cert, renewedAt: Date.now() }))
    emitVault({ phase: 'renewed', seq: cert.seq })
    return cert
  }

  // ----- me (kv-backed) -----

  /** @returns {Record<string, any> | null} */
  function loadMe () {
    try { const raw = kv.getItem(ME_STORAGE); return raw ? JSON.parse(raw) : null }
    catch (_) { return null }
  }
  /** @param {Record<string, any>} next */
  function saveMe (next) {
    kv.setItem(ME_STORAGE, JSON.stringify(next))
    me = next
    if (sync) sync.markDirty()
  }

  // ----- endorsement verify / merge (sync) -----

  /** @param {any} env @returns {Promise<boolean>} */
  async function verifyEndorsement (env) {
    if (!env || typeof env !== 'object') return false
    const { subject, rating, notes, ratedBy, issuedAt, signature } = env
    if (typeof ratedBy !== 'string' || typeof signature !== 'string') return false
    const canonical = canonicalStringify({ subject, rating, notes: typeof notes === 'string' ? notes : '', ratedBy, issuedAt })
    try { return await verifyBytes(ratedBy, new TextEncoder().encode(canonical), signature) }
    catch { return false }
  }

  // ----- la nota privada, fuera de lo firmado (privateNotes.js) -----

  /**
   * La libreta con lo que hayan guardado las OTRAS pestañas (cada app abre su iframe). Es lo que
   * se usa para contestar; `loadPeers` a secas, para seguir sin esperar. Las fichas no se modifican
   * en su sitio, se sustituyen: así se sabe qué cambió (`peerBook.js`).
   */
  async function freshPeers () { await peers.refreshPeers?.(); return loadPeers() }

  /** Saca del libro abierto las notas que quedaran dentro de un sobre. No necesita la llave. */
  function cleanPeerBook () {
    const book = loadPeers()
    const clean = takeNotesOutOfBook(book)
    if (clean !== book) setPeersDirect(clean)
  }

  /**
   * VUELVE A FIRMAR SIN NOTA la calificación a la que se le quitó. Con la llave de este aparato,
   * que es con la que firma `setRating`; si está bajo candado no hace nada y se queda pendiente.
   *
   * La fecha es la de la original MÁS UN MILISEGUNDO, y no la de ahora: así sustituye a la que
   * llevaba la nota —en tus aparatos y en quien ya la tenía, que se quedan con la más nueva— y no
   * le gana a una calificación posterior que hicieras en otro aparato. Lo mismo la ficha.
   * @param {string} publickey
   */
  async function signPendingRating (publickey) {
    const env = loadPeers()[publickey]?.myRating
    if (!env || env.signature || typeof env.rating !== 'number' || !keypair?.privateKey) return
    const signer = publickeyJwkStr
    const envelope = { subject: publickey, rating: env.rating, notes: '', ratedBy: signer, issuedAt: (Number(env.issuedAt) || 0) + 1 }
    const signature = await signBytes(masterKey(), new TextEncoder().encode(canonicalStringify(envelope)))
    // Mientras se firmaba pudo cambiar la ficha, o la cuenta abierta.
    const book = loadPeers()
    const rec = book[publickey]
    if (rec?.myRating !== env || signer !== publickeyJwkStr) return
    book[publickey] = { ...rec, myRating: { ...envelope, signature }, changedAt: stampOf(rec) + 1 }
    savePeers(book)
  }

  /** Todas las pendientes: al arrancar, al abrir el candado y tras traer fichas de otro aparato. */
  async function signPendingRatings () {
    if (locked) return
    try {
      for (const pk of Object.keys(loadPeers())) await signPendingRating(pk)
    } catch (e) { console.warn('[identity] could not sign the ratings again without their note:', /** @type {any} */ (e)?.message || e) }
  }

  /** @param {Record<string, any>} localPeers @param {Record<string, any>} remotePeers */
  async function mergePeerMaps (localPeers, remotePeers) {
    const out = { ...localPeers }
    let changed = false
    const allKeys = new Set([...Object.keys(localPeers || {}), ...Object.keys(remotePeers || {})])
    for (const pk of allKeys) {
      const a = localPeers[pk]
      const b = remotePeers[pk]
      if (a && !b) continue
      if (!a && b) {
        const adopted = { ...b }
        if (Array.isArray(adopted.endorsements)) {
          const verified = []
          for (const e of adopted.endorsements) if (await verifyEndorsement(e)) verified.push(e)
          adopted.endorsements = verified
        }
        // Se comprueba la firma con la nota puesta (la cubre) y después se saca la nota.
        out[pk] = takeNotesOut(adopted)
        changed = true
        continue
      }
      /** @type {Record<string, any>} */
      const merged = { ...a }
      const aSeen = a.lastSeen || 0
      const bSeen = b.lastSeen || 0
      // Gana la ficha que cambió MÁS TARDE (vista o tocada: `stampOf`), también para ser o no
      // contacto: antes bastaba con que una de las dos lo fuera, y un contacto que quitabas
      // volvía desde el otro aparato.
      const newer = stampOf(b) > stampOf(a) ? b : a
      if (newer === b) {
        if (b.nickname !== undefined) merged.nickname = b.nickname
        if (b.contactNotes !== undefined) merged.contactNotes = b.contactNotes
        if (b.encryptionPubkey) merged.encryptionPubkey = b.encryptionPubkey
        if (typeof b.rating === 'number') merged.rating = b.rating
        if (typeof b.blocked === 'boolean') merged.blocked = b.blocked
      }
      Object.assign(merged, newerNote(takeNotesOut(a), takeNotesOut(b), newer === b))
      merged.firstSeen = Math.min(a.firstSeen || aSeen || Date.now(), b.firstSeen || bSeen || Date.now())
      merged.lastSeen = Math.max(aSeen, bSeen)
      const changed2 = Math.max(Number(a.changedAt) || 0, Number(b.changedAt) || 0)
      if (changed2) merged.changedAt = changed2
      if (newer.isContact) merged.isContact = true; else delete merged.isContact
      if (!merged.card && b.card) merged.card = b.card
      const aMine = a.myRating
      const bMine = b.myRating
      if (bMine && (!aMine || (bMine.issuedAt || 0) > (aMine.issuedAt || 0))) {
        // Sin firma es la de un aparato mío al día que aún no pudo volver a firmarla: la firma este.
        if (!bMine.signature || await verifyEndorsement(bMine)) merged.myRating = bMine
      }
      if (hasNote(merged.myRating)) merged.myRating = withoutNote(merged.myRating)
      const byRater = new Map()
      for (const e of (a.endorsements || [])) if (e?.ratedBy) byRater.set(e.ratedBy, e)
      for (const e of (b.endorsements || [])) {
        if (!e?.ratedBy) continue
        const prev = byRater.get(e.ratedBy)
        if (prev && (prev.issuedAt || 0) >= (e.issuedAt || 0)) continue
        if (await verifyEndorsement(e)) byRater.set(e.ratedBy, e)
      }
      merged.endorsements = Array.from(byRater.values(), (e) => (hasNote(e) ? withoutNote(e) : e))
        .sort((x, y) => (y.issuedAt || 0) - (x.issuedAt || 0)).slice(0, 50)
      if (a.queryStats || b.queryStats) {
        merged.queryStats = {
          queriesMade: Math.max(a.queryStats?.queriesMade || 0, b.queryStats?.queriesMade || 0),
          queriesKnown: Math.max(a.queryStats?.queriesKnown || 0, b.queryStats?.queriesKnown || 0)
        }
      }
      if (JSON.stringify(merged) !== JSON.stringify(a)) changed = true
      out[pk] = merged
    }
    return { merged: out, changed }
  }

  async function exportLocalForSync () {
    // Las llaves privadas NO viajan al sync (no extractables): Drive respalda
    // perfil+contactos; la identidad se recupera ENROLANDO el navegador al vault.
    return {
      privateJwk: null,
      publicJwk: keypair?.publicJwk || null,
      encPrivateJwk: null,
      encPublicJwk: encKeypair?.publicJwk || null,
      me: loadMe(),
      peers: await freshPeers()
    }
  }

  /** @param {'sign' | 'enc'} kind @param {string} storageKey @param {JsonWebKey} privateJwk @param {JsonWebKey} publicJwk */
  async function adoptJwkPair (kind, storageKey, privateJwk, publicJwk) {
    const { algo, privUses } = ALGO_OF[kind]
    if (keyStore) {
      const privateKey = await crypto.subtle.importKey('jwk', privateJwk, algo, false, privUses)
      await keyStore.set(_scoped(storageKey), { privateKey, publicJwk })
      kv.removeItem(storageKey)
    } else {
      kv.setItem(storageKey, JSON.stringify({ privateJwk, publicJwk }))
    }
  }

  /** La libreta de la que partió la última fusión con Drive (van de una en una). @type {import('./peerStore.js').PeerBook | undefined} */
  let mergedFrom

  /** @param {any} merged */
  async function applyMergedFromSync (merged) {
    const localKeys = kv.getItem(KEY_STORAGE) || (keyStore && (await keyStore.get(_scoped(KEY_STORAGE)).catch(() => null)))
    if (!localKeys && merged.privateJwk && merged.publicJwk) {
      await adoptJwkPair('sign', KEY_STORAGE, merged.privateJwk, merged.publicJwk)
      if (merged.encPrivateJwk && merged.encPublicJwk) {
        await adoptJwkPair('enc', ENC_KEY_STORAGE, merged.encPrivateJwk, merged.encPublicJwk)
      }
      keypair = await loadOrCreateKeypair()
      publickeyJwkStr = JSON.stringify(keypair.publicJwk)
      encKeypair = await loadOrCreateEncKeypair()
      encPublickeyJwkStr = JSON.stringify(encKeypair.publicJwk)
      if (merged.me) kv.setItem(ME_STORAGE, JSON.stringify(merged.me))
    } else if (localKeys && merged.publicJwk) {
      const localPub = JSON.parse(localKeys).publicJwk
      if (JSON.stringify(localPub) !== JSON.stringify(merged.publicJwk)) {
        console.warn('[vault.sync] Remote keypair differs from local — keeping local keypair.')
      }
    }
    if (merged.peers && typeof merged.peers === 'object') {
      setPeersDirect(takeNotesOutOfBook(merged.peers), mergedFrom)
      signPendingRatings()
    }
  }

  /** @param {any} local @param {any} remote */
  async function mergeForSync (local, remote) {
    /** @type {import('./peerStore.js').PeerBook} */
    const from = { ...local.peers }
    mergedFrom = from
    if (!remote) return { merged: local, changed: false }
    const { merged: mergedPeers, changed } = await mergePeerMaps(from, remote.peers || {})
    return {
      merged: {
        privateJwk: local.privateJwk || remote.privateJwk,
        publicJwk: local.publicJwk || remote.publicJwk,
        encPrivateJwk: local.encPrivateJwk || remote.encPrivateJwk,
        encPublicJwk: local.encPublicJwk || remote.encPublicJwk,
        me: local.me || remote.me,
        peers: mergedPeers
      },
      changed
    }
  }

  // ----- runtime state -----

  // Las cuatro se rellenan al arrancar (`openProfileInMemory` y el final de este archivo),
  // ANTES de que se atienda ninguna petición: por eso su tipo no lleva `null`.
  /** @type {LoadedPair} */
  let keypair = /** @type {any} */ (null)
  /** @type {string} */
  let publickeyJwkStr = /** @type {any} */ (null)
  /** @type {LoadedPair} */
  let encKeypair = /** @type {any} */ (null)
  /** @type {string} */
  let encPublickeyJwkStr = /** @type {any} */ (null)
  /** @type {any} el respaldo en Drive (`createSync`), si lo hay */
  let sync = null
  /** @type {Record<string, any>} el perfil: apodo, avatar, campos (se rellena al arrancar) */
  let me = /** @type {any} */ (null)

  // ----- handlers (idénticos a la versión iframe) -----

  // Merge de un patch de perfil en `me` (preserva lo demás), saneado. Refleja el nombre en la
  // meta del perfil (para el switcher). Devuelve el `me` resultante.
  /** @param {Record<string, any> | null | undefined} patch */
  function applyMeUpdate (patch) {
    const clean = sanitizeProfilePatch(patch || {})
    me = { ...(me || {}), ...clean, publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr, updatedAt: Date.now() }
    if (clean.avatar === null) delete me.avatar
    saveMe(me)
    if (typeof clean.nickname === 'string') {
      const list = loadProfiles(); const e = list.find((p) => p.id === currentPid)
      if (e && e.name !== clean.nickname) { e.name = clean.nickname; saveProfiles(list) }
    }
    pushProfileToVault() // best-effort: mismo perfil en todos los dispositivos
    return me
  }

  // ----- PERFIL COMPARTIDO entre dispositivos (vía el vault) -----
  // El vault guarda la copia autoritativa del perfil (profileSet/profileGet en su
  // store). Al editar aquí se EMPUJA; al arrancar se JALA y gana el más nuevo
  // (updatedAt). Las llaves (publickey/encryptionPubkey) son POR dispositivo y
  // nunca se sincronizan. Todo best-effort: sin vault encendido no molesta.
  /**
   * QUÉ ES PÚBLICO Y QUÉ ES PRIVADO, en un solo sitio.
   *
   * Es la misma regla que ya decidía `publicMe()`: lo que marcaste visible es lo que ve
   * quien pregunta desde fuera. Lo que cambia es que ahora esa marca decide **cómo se
   * guarda** —en claro o en sobre— y no solo qué se enseña (`docs/datos-del-perfil.md` §2).
   *
   * @param {Record<string, any>} m
   * @returns {Array<{key:string, value:string, cls:'public'|'private'}>}
   */
  function profileFields (m) {
    /** @type {Array<{key:string, value:string, cls:'public'|'private'}>} */
    const out = []
    /** @param {string} key @param {unknown} value @param {boolean} esPublico */
    const add = (key, value, esPublico) => {
      if (typeof value !== 'string' || !value) return
      out.push({ key, value, cls: esPublico ? 'public' : 'private' })
    }
    // La clase la decide `profileFieldClasses`, que está exportada y probada: tener la
    // regla en dos sitios es como acaban divergiendo lo que se enseña y lo que se guarda.
    const clases = profileFieldClasses(m)
    for (const [k, cls] of Object.entries(clases)) add(k, m[k], cls === 'public')
    // Enlaces y campos libres viajan como UN dato cada lista: son arrays y partirlos por
    // elemento haría que reordenarlos pareciera media docena de cambios.
    /** @param {any[] | null | undefined} arr */
    const visibles = (arr) => (arr || []).filter((x) => x.visible !== false).map(({ visible, ...r }) => r)
    /** @param {any[] | null | undefined} arr */
    const ocultos = (arr) => (arr || []).filter((x) => x.visible === false)
    if (Array.isArray(m.links)) {
      const v = visibles(m.links); if (v.length) add('links', JSON.stringify(v), true)
      const o = ocultos(m.links); if (o.length) add('links_private', JSON.stringify(o), false)
    }
    if (Array.isArray(m.fields)) {
      const v = visibles(m.fields); if (v.length) add('fields', JSON.stringify(v), true)
      const o = ocultos(m.fields); if (o.length) add('fields_private', JSON.stringify(o), false)
    }
    return out
  }

  /**
   * EMPUJAR EL PERFIL, DATO A DATO Y EN SOBRES (`docs/datos-del-perfil.md`).
   *
   * Antes se mandaba el `me` entero por `profileSet`, y eso exigía la bóveda ABIERTA —era
   * ella quien decidía guardarlo, porque lo veía en claro—. Ahora cada dato viaja como un
   * sobre que la bóveda no puede leer ni fabricar, así que aceptarlo no es decisión suya y
   * el candado deja de estorbar. Los públicos van en claro porque no hay a quién sellarlos.
   *
   * Solo se manda LO QUE CAMBIÓ: cada escritura estrena generación, y reescribir un dato
   * que no cambió llenaría el llavero y el histórico de ruido.
   */
  /** @param {VaultLink} v @param {DeviceKey} device */
  async function pushProfileFields (v, device) {
    const campos = profileFields(me || {})
    const pendientes = campos.filter((c) => lastPushedFields[c.key] !== c.cls + '\u0000' + c.value)
    if (!pendientes.length) return

    const privados = pendientes.filter((c) => c.cls === 'private')
    /** @type {any} */
    let destinatarios = null
    if (privados.length) {
      destinatarios = await remoteStore({
        acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert,
        method: 'profileRecipients', args: {}, onRevoked: wipeVaultLink
      })
      if (!destinatarios?.recoveryPub) {
        throw new Error('the vault did not say who to seal the profile for')
      }
    }

    for (const c of pendientes) {
      /** @type {{ key: string, cls: string, value?: string, sobre?: any }} */
      const args = { key: c.key, cls: c.cls }
      if (c.cls === 'public') {
        args.value = c.value
      } else {
        // Envolver solo necesita PÚBLICAS: por eso esto se puede hacer aquí, en el
        // navegador, sin que ninguna privada ande suelta.
        const cek = await Content.makeContentKey()
        const e = await Content.encryptWithCek({ cek, gen: 0, plaintext: c.value })
        /** @type {Record<string, any>} */
        const wraps = { '#recovery': await Content.wrapForMember({ cek, memberEncPub: destinatarios.recoveryPub }) }
        for (const m of destinatarios.members || []) {
          if (m.encPub) wraps[m.pub] = await Content.wrapForMember({ cek, memberEncPub: m.encPub })
        }
        args.sobre = { e, wraps }
      }
      await remoteStore({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, method: 'profilePut', args, onRevoked: wipeVaultLink })
      lastPushedFields[c.key] = c.cls + '\u0000' + c.value
    }
  }

  /** Lo último que se consiguió empujar de cada dato, para no reescribir lo que no cambió. */
  /** @type {Record<string, string>} */
  const lastPushedFields = Object.create(null)

  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let profilePushTimer
  /**
   * CÓMO FUE EL ÚLTIMO EMPUJÓN. Se guarda para que la UI pueda decir «esto no se guardó»
   * en vez de enseñar un perfil que solo existe en este aparato. Sin esto, el usuario ve
   * su cambio en pantalla y cree que está hecho.
   */
  // `ok: null` = TODAVÍA NO SE HA EMPUJADO NADA. Nacía en `true`, así que «nunca se
  // intentó» y «salió bien» se veían igual — un valor por defecto que dice que sí, en la
  // función que existe justamente para no tragarse el fallo. Quien pregunte tiene que
  // poder distinguir las tres cosas, y por eso son tres valores y no dos.
  /** @type {{ ok: boolean | null, at: number, error: string | null }} */
  let lastProfilePush = { ok: null, at: 0, error: null }
  function pushProfileToVault () {
    const v = loadVaultCert(); const device = loadVaultDevice()
    if (!v?.cert || !device) return
    clearTimeout(profilePushTimer)
    profilePushTimer = setTimeout(() => {
      pushProfileFields(v, device)
        .then(() => { lastProfilePush = { ok: true, at: Date.now(), error: null } })
        .catch((e) => {
          // EL FALLO SE VE. Aquí había un `.catch(() => {})` con un comentario que decía
          // «se reintenta en la próxima edición», y era falso de dos maneras: la próxima
          // edición se encontraba la bóveda cerrada otra vez, y mientras tanto el aparato
          // se quedaba con datos que nadie más tenía. Es exactamente lo que produjo el
          // «edito y no funciona, y cada dispositivo ve algo distinto».
          lastProfilePush = { ok: false, at: Date.now(), error: /** @type {any} */ (e)?.message || String(e) }
          try { console.warn('[identity] the profile change did NOT reach the vault:', lastProfilePush.error) } catch (_) {}
        })
    }, 800) // debounce: ediciones seguidas = un solo push
  }
  /**
   * SIN PAPEL, SE PREGUNTA. Y AL ARRANCAR, SOLO.
   *
   * Un aparato que perdió su certificado no puede firmar, ni leer, ni renovar: TODO lo que
   * habla con la bóveda lo exige. Así que tampoco tenía forma de enterarse de que lo habían
   * echado —el aviso firmado se emite al quitarlo, y si estaba apagado la cola del proxy
   * dura 24 h— y se quedaba enseñando para siempre una cuenta que ya no era suya.
   *
   * Se pregunta con la llave del propio aparato, que es la que el acta nombra, y a la
   * maestra que dice la propia acta (`sealer`). Si sigue dentro, no pasa nada. Si no, la
   * bóveda contesta con el aviso FIRMADO y aquí se ejecuta el borrado.
   */
  async function askIfStillAMember () {
    try {
      const acta = loadActa()
      if (!acta || Acta.canSeal(acta, publickeyJwkStr)) return       // sello yo: no hay cuenta ajena que confirmar
      // El acta que ya tengo no me nombra: no hace falta preguntar nada, el acta manda y va
      // firmada. (Normalmente esto lo resuelve `adoptActa` al recibirla.)
      if (!(acta.members || []).some((m) => m?.pub === publickeyJwkStr)) {
        console.warn('[identity] the stored record does not list this device: removing the account')
        return wipeVaultLink()
      }
      const v = loadVaultCert()
      if (v?.cert && loadVaultDevice()) return                      // con papel, ya lo comprueba el camino normal
      const r = await remoteCheck({
        acta,
        master: /** @type {string} */ (Acta.sealersOf(acta)[0] || null),
        proxy: v?.proxy || 'wss://proxy.dotrino.com',
        device: { publickey: publickeyJwkStr, privateKey: masterKey(), encKey: encKeypair?.privateKey || null },
        onRevoked: wipeVaultLink
      })
      if (r?.error) console.warn('[identity] could not confirm membership with the vault:', r.error)
    } catch (e) { console.warn('[identity] could not confirm membership with the vault:', /** @type {any} */ (e)?.message || e) }
  }

  /**
   * EL TOQUE AL ARRANCAR. Corre en cada apertura de la identidad, así que es también el
   * momento en el que este aparato se entera de que lo echaron: la bóveda contesta al
   * revocado —tiene que hacerlo— con el aviso FIRMADO, que es lo único que le borra la
   * cuenta. Sin `onRevoked` ese aviso llegaba y se tiraba a la basura, y el aparato se
   * quedaba enseñando un perfil del que ya no era, para siempre, sin que nadie pulsara
   * nada porque no había nada que pulsar.
   */
  /**
   * COMPONE EL `me` CON LO QUE SE PUDO ABRIR. Devuelve si cambió algo, para no avisar de
   * una sincronización que no movió nada.
   *
   * `links`/`fields` viajan como UN dato cada lista (y su gemelo privado), así que aquí se
   * vuelven a juntar con su marca de visibilidad — que es de dónde salió la separación.
   */
  /** @param {Record<string, any>} content @returns {boolean} */
  function applyPulledProfile (content) {
    const antes = JSON.stringify(me || {})
    const next = { ...(me || {}) }
    /** @param {string} json @param {boolean} visible */
    const lista = (json, visible) => {
      try { return (JSON.parse(json) || []).map((/** @type {any} */ x) => ({ ...x, visible })) } catch (_) { return [] }
    }
    for (const [k, v] of Object.entries(content)) {
      if (k === 'links' || k === 'fields' || k === 'links_private' || k === 'fields_private') continue
      next[k] = v
    }
    if (content.links != null || content.links_private != null) {
      next.links = [...lista(content.links, true), ...lista(content.links_private, false)]
    }
    if (content.fields != null || content.fields_private != null) {
      next.fields = [...lista(content.fields, true), ...lista(content.fields_private, false)]
    }
    next.publickey = publickeyJwkStr
    next.encryptionPubkey = encPublickeyJwkStr
    if (JSON.stringify(next) === antes) return false
    me = next
    saveMe(me)
    if (typeof next.nickname === 'string') {
      const list = loadProfiles(); const e = list.find((p) => p.id === currentPid)
      if (e && e.name !== next.nickname) { e.name = next.nickname; saveProfiles(list) }
    }
    return true
  }

  async function pullProfileFromVault () {
    try {
      const v = loadVaultCert(); const device = loadVaultDevice()
      // SE TOCA AUNQUE EL PAPEL ESTÉ VENCIDO. Antes se salía sin llamar, y ese es justo el
      // aparato que más falta le hace: no puede firmar, ni leer, ni renovar —o sea que ya
      // está roto para todo— y encima era el único que no tenía forma de enterarse de que
      // lo habían echado. La bóveda contesta «vencido» y no pasa nada; y si además ya no
      // está en el acta, contesta con el aviso firmado y aquí se le borra la cuenta.
      if (!v?.cert || !device) return
      // EL PAQUETE LO ARMA ESTE APARATO (dueño, 2026-09-03). La bóveda entrega los sobres
      // que tiene; aquí se abren los que nos tocan y se compone el perfil.
      const b = await remoteStore({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, method: 'profileBundle', args: {}, onRevoked: wipeVaultLink })
      const entries = b?.entries || {}
      if (!Object.keys(entries).length) {
        // La bóveda aún no tiene perfil: sembrar con el local (si tiene contenido).
        if (me?.nickname || me?.avatar) pushProfileToVault()
        return
      }
      const keyring = (b.wraps || []).map((/** @type {any} */ w) => ({ gen: w.gen, wraps: { [publickeyJwkStr]: w.wrap } }))
      /** @type {Record<string, any>} */
      const content = {}
      for (const [key, e] of Object.entries(/** @type {Record<string, any>} */ (entries))) {
        try {
          if (e.cls === 'public') { content[key] = e.pubv; continue }
          content[key] = await Content.decryptWithKeyring({
            envelope: e.e, keyring, myPub: publickeyJwkStr, myEncPrivateKey: encKeypair.privateKey
          })
        } catch (_) {
          // SIN ENVOLTURA NO SE INVENTA NADA. Un aparato que entró después de escribirse un
          // dato no tiene su llave hasta que el dueño abra la bóveda; dejarlo fuera es
          // correcto, y poner un valor por defecto sería fabricar un perfil falso.
        }
      }
      if (!applyPulledProfile(content)) return
      emitVault({ phase: 'profile-sync' })
    } catch (_) { /* vault apagado: el perfil local sigue mandando */ }
  }

  // ----- CANDADO por contraseña (OPCIONAL, POR PERFIL, LOCAL de este dispositivo) -----
  // El hash (PBKDF2) vive solo en el kv de ESTE navegador: no viaja al vault ni a
  // otros dispositivos (cada uno decide si protege su acceso y con qué contraseña).
  // Al desbloquear, la prueba va a sessionStorage (por PESTAÑA): sobrevive al
  // refresco y muere al cerrar la pestaña. No cifra datos: es un gate de acceso.
  const PWD_STORAGE = 'dotrino.identity.pwd'
  const PWD_SESSION = 'dotrino.identity.pwd.proof'
  const PWD_ITER = 300000
  let locked = false
  /** @param {ArrayBuffer | Uint8Array} buf */
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  /** @param {unknown} password @param {string} saltB64 @param {number} iter @returns {Promise<string>} */
  async function derivePwd (password, saltB64, iter) {
    const salt = Uint8Array.from(atob(saltB64), (c) => c.charCodeAt(0))
    const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(password)), 'PBKDF2', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, km, 256)
    return b64(bits)
  }
  const loadPwd = () => { try { return JSON.parse(kv.getItem(PWD_STORAGE) || 'null') } catch (_) { return null } }
  const sessionProof = () => { try { return sessionKv?.getItem(_scoped(PWD_SESSION)) || null } catch (_) { return null } }
  function refreshLockState () {
    const pwd = loadPwd()
    locked = !!pwd && sessionProof() !== pwd.verifier
  }
  // Métodos disponibles AUN bloqueado (gestionar perfiles y el propio candado;
  // nada que lea datos o firme).
  const LOCK_EXEMPT = new Set([
    'profileLockStatus', 'unlockProfile', 'listProfiles', 'currentProfile',
    // Entrar con usuario y contraseña abre OTRA cuenta: que la de aquí esté bajo llave no
    // tiene nada que ver, y exigir abrirla primero dejaría fuera a quien viene a entrar en
    // la suya desde un equipo prestado.
    'switchProfile', 'createProfile', 'loginWithPassword',
    'profileActa', 'profileMembers', 'myMembership', 'isMaster', 'sealerChain'
  ])

  /**
   * ¿QUÉ SE LE DEJA VER A ESTE ORIGEN? El corazón del permiso por origen.
   *
   * `id:whoami` —solo quién eres, sin ningún dato— se concede sin preguntar: quien llega
   * aquí ya pasó el filtro de orígenes del iframe, y preguntarlo treinta veces al día por
   * aplicaciones del mismo dueño es ceremonia, no seguridad.
   *
   * Todo lo DEMÁS (nombre, foto, correo, redes) exige una concesión guardada, y si no la
   * hay se pregunta. Lo que el usuario diga se guarda por origen y se puede retirar.
   *
   * Y si no hay a quién preguntar —Node, o un cliente que no muestra el panel— se devuelve
   * lo que ya estuviera concedido y nada más. **No se amplía en silencio**: sin respuesta,
   * la respuesta es no.
   */
  /** @param {unknown} origin @param {string[]} pedidos @param {unknown} [onBehalfOf] @returns {Promise<string[]>} */
  async function consentFor (origin, pedidos, onBehalfOf = null) {
    const org = String(origin || '').trim()
    const behalf = behalfName(onBehalfOf)
    const key = grantKey(org, behalf)
    // APUNTA CUÁNDO SE USÓ. Sin esto, «dónde se usó mi identidad» solo puede decir qué
    // concediste, no si sigue usándose — y eso es lo que hace que uno se decida a retirar
    // un permiso que ya no hace falta. Se apunta aunque solo se pida el mínimo: entrar es
    // usar, lleve datos o no.
    const marcarUso = () => {
      if (!org) return
      const g = loadGrants()
      const prev = g[key] || { scopes: [], at: Date.now() }
      g[key] = { ...prev, lastUsed: Date.now(), ...(behalf ? { onBehalfOf: behalf } : {}) }
      saveGrants(g)
    }
    const base = pedidos.filter((s) => s === 'id:whoami')
    const extra = pedidos.filter((s) => s !== 'id:whoami')
    if (!extra.length) { marcarUso(); return pedidos }
    // Sin origen no se puede llevar la cuenta de a quién se le concedió qué, así que no se
    // concede nada más que el mínimo. Es el caso de Node y el de una llamada interna.
    if (!org) return base.length ? base : ['id:whoami']

    const yaTiene = grantedTo(key)
    const faltan = extra.filter((s) => !yaTiene.includes(s))
    if (!faltan.length) { marcarUso(); return pedidos }

    if (typeof askConsent !== 'function') {
      const conocidos = [...base, ...extra.filter((s) => yaTiene.includes(s))]
      marcarUso()
      return conocidos.length ? conocidos : ['id:whoami']
    }
    let ok = false
    try { ok = !!(await askConsent({ origin: org, scopes: faltan, already: yaTiene, onBehalfOf: behalf || null })) } catch (_) { ok = false }
    if (!ok) {
      const conocidos = [...base, ...extra.filter((s) => yaTiene.includes(s))]
      marcarUso()
      return conocidos.length ? conocidos : ['id:whoami']
    }
    const g = loadGrants()
    g[key] = {
      scopes: [...new Set([...yaTiene, ...faltan])].sort(),
      at: (g[key]?.at) || Date.now(), lastUsed: Date.now(),
      ...(behalf ? { onBehalfOf: behalf } : {})
    }
    saveGrants(g)
    return pedidos
  }

  const handlers = {
    async profileLockStatus () {
      refreshLockState()
      return { protected: !!loadPwd(), locked }
    },
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async unlockProfile ({ password }) {
      const pwd = loadPwd()
      if (!pwd) { locked = false; return { ok: true, locked: false } }
      // Freno de fuerza bruta (un PIN de 4 dígitos se adivina probando): tras 5
      // fallos, espera exponencial (2^n s, tope 5 min) persistida en el kv.
      const tries = (() => { try { return JSON.parse(kv.getItem('dotrino.identity.pwd.tries') || 'null') } catch (_) { return null } })() || { n: 0, at: 0 }
      const waitMs = tries.n >= 5 ? Math.min(2 ** (tries.n - 4) * 1000, 5 * 60 * 1000) : 0
      const left = tries.at + waitMs - Date.now()
      if (left > 0) throw new Error(`too many attempts: wait ${Math.ceil(left / 1000)} s`)
      const proof = await derivePwd(password, pwd.salt, pwd.iter)
      if (proof !== pwd.verifier) {
        kv.setItem('dotrino.identity.pwd.tries', JSON.stringify({ n: tries.n + 1, at: Date.now() }))
        throw new Error('wrong password')
      }
      kv.removeItem('dotrino.identity.pwd.tries')
      try { sessionKv?.setItem(_scoped(PWD_SESSION), proof) } catch (_) {}
      locked = false
      // Abrir es cuando se limpia el acta de aparatos muertos. Por detrás: abrir no puede
      // esperar a sellar, y si falla se dice, no se calla.
      pruneExpiredDevices()
        .catch((e) => console.warn('[identity] could not remove expired devices:', e.message))
        .then(() => completeKeyring())
        .catch((e) => console.warn('[identity] could not complete the content key wraps:', e.message))
      signPendingRatings()
      return { ok: true, locked: false }
    },
    // Poner/cambiar contraseña (requiere estar desbloqueado; cambiar exige la actual vía unlock previo).
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async setProfilePassword ({ password }) {
      if (locked) throw new Error('profile locked')
      if (!password || String(password).length < 4) throw new Error('password must be at least 4 characters')
      const salt = b64(crypto.getRandomValues(new Uint8Array(16)))
      const verifier = await derivePwd(password, salt, PWD_ITER)
      kv.setItem(PWD_STORAGE, JSON.stringify({ v: 1, salt, iter: PWD_ITER, verifier }))
      try { sessionKv?.setItem(_scoped(PWD_SESSION), verifier) } catch (_) {}
      return { ok: true }
    },
    async removeProfilePassword () {
      if (locked) throw new Error('profile locked')
      kv.removeItem(PWD_STORAGE)
      try { sessionKv?.removeItem(_scoped(PWD_SESSION)) } catch (_) {}
      return { ok: true }
    },

    async makeChallenge () {
      const nonce = crypto.randomUUID()
      rememberNonce(nonce)
      return { nonce }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async signChallenge ({ nonce }) {
      if (!nonce || typeof nonce !== 'string') throw new Error('nonce required')
      const bytes = new TextEncoder().encode(nonce)
      const signature = await signBytes(masterKey(), bytes)
      return { nonce, publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr, signature }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async verifyResponse ({ nonce, publickey, signature, encryptionPubkey }) {
      if (!nonce || !publickey || !signature) return { ok: false }
      if (!isFreshNonce(nonce)) return { ok: false, reason: 'nonce expired or unknown' }
      const bytes = new TextEncoder().encode(nonce)
      const ok = await verifyBytes(publickey, bytes, signature)
      if (!ok) return { ok: false }
      const patch = {}
      if (typeof encryptionPubkey === 'string' && encryptionPubkey) patch.encryptionPubkey = encryptionPubkey
      const peer = upsertPeer(publickey, patch)
      return { ok: true, publickey, encryptionPubkey: encryptionPubkey || null, peer }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async getPeer ({ publickey }) {
      const p = await freshPeers()
      return p[publickey] || null
    },

    /**
     * BLOQUEAR a alguien (dueño, 2026-10-05): un indicador PRIVADO, aparte de la calificación.
     * No se firma ni se publica —no es una opinión sobre esa persona, es tu decisión de no
     * recibirla—, viaja con el libro de contactos a tu bóveda y a tus aparatos, y lo respeta
     * cada app que recibe mensajes (el messenger, el primero). Desbloquear deja `false` y no
     * borra el campo: así el cambio también llega a los demás aparatos.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setBlocked ({ publickey, blocked }) {
      if (!publickey) throw new Error('publickey required')
      return upsertPeer(publickey, { blocked: !!blocked, changedAt: Date.now() })
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async setNickname ({ publickey, nickname }) {
      return upsertPeer(publickey, { nickname: String(nickname || '').slice(0, 40) })
    },

    /**
     * CALIFICAR a alguien: el número se firma y se reparte; la nota se queda en la ficha y no
     * entra en lo firmado (`privateNotes.js`).
     *
     * Dos cosas que las apps ya publicadas mandan sin querer, y que aquí no hacen daño:
     *   · **Una nota sin calificar** llega como un 0 con nota. Si no había calificación, se guarda
     *     la nota y no se firma ningún 0. Un 0 sin nota, o sobre una que ya existía, es un 0 de
     *     verdad y se firma. Quien quiera decirlo sin rodeos: `setPeerNotes`.
     *   · **Una nota vacía NO borra la que hay.** Es también lo que manda una tarjeta que no la
     *     vio. Para borrarla está `setPeerNotes(publickey, '')`.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setRating ({ publickey, rating, notes }) {
      const prev = (await freshPeers())[publickey]
      const note = typeof notes === 'string' ? notes.slice(0, 500) : ''
      const number = rating == null ? NaN : Number(rating)
      const noteOnly = Number.isNaN(number) || (number <= 0 && !!note && !prev?.myRating)
      /** @type {Record<string, any>} */
      const patch = {}
      // Con fecha solo si cambia: una app que devuelve la nota que leyó antes no la hace nueva.
      if (note && note !== prev?.notes) Object.assign(patch, { notes: note, notesAt: Date.now() })
      if (!noteOnly) {
        const r = Math.max(0, Math.min(5, number))
        const envelope = { subject: publickey, rating: r, notes: '', ratedBy: publickeyJwkStr, issuedAt: Date.now() }
        const signature = await signBytes(masterKey(), new TextEncoder().encode(canonicalStringify(envelope)))
        Object.assign(patch, { myRating: { ...envelope, signature }, rating: r })
      }
      return upsertPeer(publickey, patch)
    },

    /**
     * TU NOTA PRIVADA sobre alguien (la de la tarjeta; `''` la borra). No califica ni se firma:
     * viaja solo con tus contactos, a tu bóveda y a tus aparatos.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setPeerNotes ({ publickey, notes }) {
      if (!publickey) throw new Error('publickey required')
      const now = Date.now()
      return upsertPeer(publickey, { notes: String(notes ?? '').slice(0, 500), notesAt: now, changedAt: now })
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async mergeEndorsements ({ subject, endorsements, askerPubkey }) {
      if (!subject || !Array.isArray(endorsements)) return { merged: 0, total: 0 }
      const existing = (await freshPeers())[subject] || { publickey: subject, firstSeen: Date.now() }
      const current = Array.isArray(existing.endorsements) ? existing.endorsements : []
      const byRater = new Map()
      for (const e of current) if (e?.ratedBy) byRater.set(e.ratedBy, e)
      let merged = 0
      for (const env of endorsements) {
        if (!env || typeof env !== 'object') continue
        const { subject: s, rating, notes, ratedBy, issuedAt, signature } = env
        if (s !== subject) continue
        if (typeof ratedBy !== 'string' || !ratedBy) continue
        if (ratedBy === publickeyJwkStr) continue
        if (typeof signature !== 'string') continue
        if (typeof rating !== 'number' || rating < 0 || rating > 5) continue
        const prev = byRater.get(ratedBy)
        if (prev && (prev.issuedAt || 0) >= (issuedAt || 0)) continue
        const canonical = canonicalStringify({ subject: s, rating, notes: typeof notes === 'string' ? notes : '', ratedBy, issuedAt })
        const ok = await verifyBytes(ratedBy, new TextEncoder().encode(canonical), signature)
        if (!ok) continue
        // Comprobada la firma, la nota ajena no se guarda (y nada que la firma no cubra tampoco).
        byRater.set(ratedBy, withoutNote(env))
        merged++
      }
      const all = Array.from(byRater.values()).sort((a, b) => (b.issuedAt || 0) - (a.issuedAt || 0)).slice(0, 50)
      // Sobre la ficha de AHORA: mientras se comprobaban las firmas pudo guardarse una nota o una
      // calificación de esta misma persona, y escribir la de antes la perdería.
      const peersMap = loadPeers()
      peersMap[subject] = { ...(peersMap[subject] || existing), publickey: subject, endorsements: all, lastSeen: Date.now() }
      if (typeof askerPubkey === 'string' && askerPubkey && askerPubkey !== publickeyJwkStr) {
        const askerRecord = peersMap[askerPubkey] || { publickey: askerPubkey, firstSeen: Date.now() }
        const stats = { queriesMade: 0, queriesKnown: 0, ...askerRecord.queryStats }
        stats.queriesMade = (stats.queriesMade || 0) + 1
        const knewIt = !!(existing.myRating) || (Array.isArray(existing.endorsements) && existing.endorsements.length > 0)
        if (knewIt) stats.queriesKnown = (stats.queriesKnown || 0) + 1
        peersMap[askerPubkey] = { ...askerRecord, queryStats: stats, lastSeen: askerRecord.lastSeen || Date.now() }
      }
      savePeers(peersMap)
      return { merged, total: all.length }
    },

    /**
     * LO QUE SE LE CONTESTA A OTRO que pregunta por `subject`. Las apps lo mandan tal cual, así
     * que de aquí solo sale lo firmado y sin nota. Lo tuyo, con tu nota: `getPeer`.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async getRatingsForSubject ({ subject }) {
      await freshPeers()
      try { await signPendingRating(subject) } catch (e) { console.warn('[identity] could not sign the rating again without its note:', /** @type {any} */ (e)?.message || e) }
      const r = loadPeers()[subject]
      const endorsements = Array.isArray(r?.endorsements) ? r.endorsements : []
      return { mine: shareable(r?.myRating), endorsements: endorsements.map(shareable).filter((/** @type {any} */ e) => e !== null) }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async recordQuery ({ askerPubkey, subject }) {
      if (!askerPubkey || askerPubkey === publickeyJwkStr) return null
      const peersMap = await freshPeers()
      const askerRecord = peersMap[askerPubkey] || { publickey: askerPubkey, firstSeen: Date.now() }
      const stats = { queriesMade: 0, queriesKnown: 0, ...askerRecord.queryStats }
      stats.queriesMade = (stats.queriesMade || 0) + 1
      if (subject) {
        const subjectRec = peersMap[subject]
        const knewIt = !!(subjectRec?.myRating) || (Array.isArray(subjectRec?.endorsements) && subjectRec.endorsements.length > 0)
        if (knewIt) stats.queriesKnown = (stats.queriesKnown || 0) + 1
      }
      peersMap[askerPubkey] = { ...askerRecord, queryStats: stats, lastSeen: askerRecord.lastSeen || Date.now() }
      savePeers(peersMap)
      return peersMap[askerPubkey]
    },

    async listPeers () {
      return Object.values(await freshPeers()).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0))
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async forgetPeer ({ publickey }) {
      const p = await freshPeers()
      delete p[publickey]
      savePeers(p)
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async addContact ({ publickey, nickname, encryptionPubkey, lastToken, notes }) {
      if (!publickey) throw new Error('publickey required')
      /** @type {Record<string, any>} */
      const patch = { isContact: true }
      if (nickname != null) patch.nickname = String(nickname).slice(0, 40)
      if (encryptionPubkey) patch.encryptionPubkey = encryptionPubkey
      if (lastToken) patch.lastToken = lastToken
      if (notes != null) patch.contactNotes = String(notes).slice(0, 300)
      return upsertPeer(publickey, patch)
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async updateContact ({ publickey, patch }) {
      if (!publickey) throw new Error('publickey required')
      if (!patch || typeof patch !== 'object') return null
      /** @type {Record<string, any>} */
      const allowed = {}
      for (const k of ['nickname', 'encryptionPubkey', 'lastToken', 'contactNotes']) if (k in patch) allowed[k] = patch[k]
      return upsertPeer(publickey, allowed)
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async removeContact ({ publickey }) {
      const p = await freshPeers()
      if (!p[publickey]) return null
      const { isContact: _gone, ...rec } = p[publickey]
      // Quitarlo es un CAMBIO: con fecha, para que no vuelva desde otro aparato (`peerSync.js`).
      rec.changedAt = Date.now()
      p[publickey] = rec
      savePeers(p)
      return rec
    },

    /**
     * Firma. Con `sign` en el acta, firma aquí mismo (como siempre). Si este dispositivo
     * RENUNCIÓ a firmar —o el master se lo quitó— la petición se re-enruta a quien sí
     * firma (tu bóveda) y vuelve su firma: la identidad de cara a los demás sigue siendo
     * UNA, y este aparato deja de poder firmar por ti aunque lo roben.
     *
     * El `identify` del transporte es la excepción y SIEMPRE se firma en local: es lo que
     * identifica esta conexión ante el proxy, no una firma tuya de cara a nadie, y sin él
     * el dispositivo no podría ni hablar con la bóveda para pedirle que firme.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async signData ({ data }) {
      if (data == null) throw new Error('data required')
      const local = async () => {
        const bytes = new TextEncoder().encode(canonicalStringify(data))
        const acta = loadActa()
        return {
          signature: await signBytes(masterKey(), bytes),
          publickey: publickeyJwkStr,
          // A NOMBRE DE QUIÉN VA. `publickey` es la llave de ESTE aparato, y las apps la
          // venían guardando como si fuera la identidad: publicar desde el teléfono y
          // desde el PC quedaba a nombre de dos «personas» distintas, y la reputación se
          // repartía entre ellas en vez de acumularse.
          //
          // La identidad es el `profileId` —la llave del génesis, que no cambia nunca— y
          // la cadena es lo que prueba que este firmante le pertenece. Van juntos porque
          // por separado no sirven: el `profileId` solo es una afirmación, y la cadena sin
          // él no dice a quién atribuir.
          profileId: acta?.profileId || publickeyJwkStr,
          chain: sealerChain()
        }
      }
      const acta = loadActa()
      const puedeFirmar = !acta || Acta.memberCan(acta, publickeyJwkStr, 'sign', loadRenounces())
      if (puedeFirmar || data?.op === 'identify') return local()

      const v = loadVaultCert(); const device = loadVaultDevice()
      if (!v?.cert || !device) {
        throw new Error('profile-without-signer: this device no longer signs for you and is not connected to any vault that can')
      }
      maybeRenewVaultCert()
      try {
        const firmado = await remoteSign({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, payload: data, onRevoked: wipeVaultLink })
        // A NOMBRE DE QUIÉN, TAMBIÉN CUANDO FIRMA LA BÓVEDA. La respuesta del daemon trae
        // `signature` y `publickey` y nada más, así que por este camino la firma salía sin
        // identidad ni cadena: quien la recibía no podía ni verificarla (le falta el acta que
        // dice que ese firmante es de este perfil) ni atribuirla a nadie. Se completa con lo
        // que este aparato ya tiene: el `profileId` y la cadena son del PERFIL, no de quien
        // firma, y los dos lados están en la misma.
        //
        // Si el acta de este aparato estuviera atrasada y la bóveda firmara con una llave
        // admitida después, la cadena no la incluiría y el receptor lo rechazará por
        // «firmante-no-autorizado» — ruidoso y correcto: lo que falta ahí es sincronizar el
        // acta, no aflojar la comprobación.
        return { ...firmado, profileId: acta?.profileId || publickeyJwkStr, chain: sealerChain() }
      }
      catch (e) { return handleVaultError(e) }
    },

    /**
     * UNA PRUEBA PARA ALGUIEN EN CONCRETO, Y POR UN RATO (`vault/assertion.js`).
     *
     * `signData` firma «esto lo firmé yo» y no dice para quién: el mismo sobre valía ante
     * el proxio y ante geo. Esto firma «esto lo firmé yo, PARA `aud`, contestando a
     * `nonce`, y vale hasta `exp`».
     *
     * Firma por el camino de siempre —`signData`—, y eso no es un atajo: así hereda el
     * re-enrutado a la bóveda cuando este aparato ya no firma por ti, y la prueba sale
     * igual desde el teléfono que desde el PC.
     *
     * QUÉ DATOS LLEVA. Solo los que el perfil YA comparte (`publicMe`), y nunca más de lo
     * que dan los alcances pedidos. La pantalla de permiso —donde se podrá conceder algo
     * oculto a un destinatario concreto— es la fase siguiente
     * (`dotrino-vault/docs/inicio-de-sesion.md`); hasta entonces esto no entrega nada que
     * no se entregue ya, que es la forma de no adelantar una decisión del usuario.
     */
    /**
     * QUÉ LE HAS CONCEDIDO A CADA APLICACIÓN. Es la mitad que hace que el permiso sea del
     * usuario y no un trámite: si no se puede ver ni retirar, conceder no significa nada.
     */
    async listGrants () {
      const g = loadGrants()
      return Object.entries(g).map(([key, v]) => ({
        origin: key.split('|')[0], scopes: v?.scopes || [], at: v?.at || 0,
        lastUsed: v?.lastUsed || v?.at || 0,
        ...(v?.onBehalfOf ? { onBehalfOf: v.onBehalfOf } : {})
      })).sort((a, b) => b.lastUsed - a.lastUsed)
    },
    /**
     * Retirar lo concedido a una aplicación. La próxima vez que pida, se vuelve a preguntar.
     * `onBehalfOf` es obligatorio para las que piden por otro (el puente): retirar el permiso
     * de UNA no puede quitárselo a todas las que entran por el mismo sitio.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async revokeGrant ({ origin, onBehalfOf } = {}) {
      const g = loadGrants()
      const key = grantKey(String(origin || ''), behalfName(onBehalfOf))
      if (!(key in g)) return { ok: false }
      delete g[key]; saveGrants(g)
      return { ok: true }
    },

    /**
     * `onBehalfOf` es EN NOMBRE DE QUIÉN dice pedir el origen. Lo usa el puente OIDC, que
     * pide por una aplicación de fuera: sin esto, todas ellas se verían como una sola
     * entrada («Sso») y el usuario no sabría a quién le está dejando entrar.
     *
     * Es una AFIRMACIÓN del origen, no un hecho comprobable — y por eso se enseña siempre
     * subordinado a él («sso.dotrino.com dice: Tal App»), nunca en su lugar. Quien
     * responde por lo que pase sigue siendo el origen.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async requestAssertion ({ audience, nonce, scopes, ttlMs, onBehalfOf, __origin } = {}) {
      if (typeof audience !== 'string' || !audience.trim()) throw new Error('audience required')
      if (typeof nonce !== 'string' || !nonce) throw new Error('nonce required')
      const acta = loadActa()
      // A NOMBRE DE QUIÉN va: la identidad es el `profileId`, no la llave de este aparato.
      const sub = acta?.profileId || publickeyJwkStr
      const granted = await consentFor(__origin, cleanScopes(scopes), onBehalfOf)
      const permitido = claimsAllowed(granted)
      /** @type {Record<string, unknown>} */
      const claims = {}
      if (permitido.size) {
        /** @type {Record<string, any>} */
        const pub = await handlers.publicMe()
        if (permitido.has('name')) {
          const n = pub.nickname || [pub.nombres, pub.apellidos].filter(Boolean).join(' ').trim()
          if (n) claims.name = n
        }
        if (permitido.has('avatar') && pub.avatar) claims.avatar = pub.avatar
        if (permitido.has('email') && pub.email) claims.email = pub.email
        if (permitido.has('links') && Array.isArray(pub.links) && pub.links.length) claims.links = pub.links
      }
      const ttl = Math.min(Math.max(Number(ttlMs) || ASSERTION_DEFAULT_TTL_MS, 1000), ASSERTION_MAX_TTL_MS)
      const iat = Date.now()
      const body = assertionBody({ sub, aud: audience, nonce, scopes: granted, claims, iat, exp: iat + ttl })
      const { signature, publickey, profileId, chain } = await handlers.signData({ data: body })
      // QUIEN FIRMÓ TIENE QUE SER DE ESTE PERFIL. Si `signData` se re-enrutó a una bóveda
      // de otra cuenta, la prueba diría `sub` de una y firma de otra: no se arregla, se
      // para. Verificarla fallaría igual, pero mucho más lejos y con otro nombre.
      if (profileId !== sub) throw new Error('assertion: the signer belongs to another profile')
      return { assertion: { ...body, signature, publickey, chain } }
    },

    // ----- delegación de capacidad: la maestra firma un cert para una sub-clave -----
    // de dispositivo `sub`, acotado por `scope` y `exp`, revocable por `nonce`.
    // Es la ÚNICA forma en que la autoridad sale de la clave maestra, y va limitada.

    /**
     * EL PAPEL NO CADUCA POR RELOJ: lleva el `seq` del acta con el que se emitió.
     *
     * `ttlMs`/`exp` se aceptan y se IGNORAN a propósito, para no romper a quien todavía los
     * pasa (el daemon, `enroll.js`). Reventar ahí dejaría sin emparejar a media cadena por
     * un parámetro que ya no significa nada.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async signDelegation ({ sub, scope, nonce, label, supersede }) {
      if (!sub || typeof sub !== 'string') throw new Error('sub (device pubkey) required')
      if (!scope || (typeof scope !== 'string' && !Array.isArray(scope))) throw new Error('scope required')
      const iat = Date.now()
      // El acta con la que se emite. Sin acta no hay papel: el certificado dice «una
      // selladora de ESTE perfil, mirando ESTA acta, avaló esta llave», y sin acta no se
      // puede decir ninguna de las dos cosas.
      const acta = loadActa()
      if (!acta) throw Object.assign(new Error('this profile has no record to issue against'), { code: 'no-record' })
      // `iss` se FUERZA a la propia maestra: el usuario no puede emitir cert para otro emisor.
      const cert = await signDelegationWith(masterKey(), publickeyJwkStr, { sub, scope, iat, seq: acta.seq, nonce: nonce || crypto.randomUUID() })
      const store = loadDelegations()
      // `nonce` va siempre: se pasa arriba, dado o recién sacado.
      store[/** @type {string} */ (cert.nonce)] = { nonce: cert.nonce, sub, scope, iat, seq: acta.seq, label: typeof label === 'string' ? label.slice(0, 60) : '' }
      saveDelegations(store)
      // UNA LLAVE, UN CERTIFICADO VIGENTE. Renovar emitía uno nuevo y dejaba vivo el
      // anterior: el mismo aparato salía dos veces en la lista (parecían dos máquinas) y,
      // peor, «quitar el dispositivo» revocaba UN cert y el aparato seguía entrando con el
      // otro — a veces justo con el que llevaba `vault:admin`. Al firmar, los certs previos
      // de esa misma `sub` se retiran. Silencioso a propósito: NO se emite el aviso de
      // autoborrado (eso solo lo dispara una revocación de verdad, desde el mostrador).
      if (supersede !== false) revokePriorCertsFor(sub, cert.nonce)
      return { cert }
    },

    /**
     * Retira TODOS los certificados vigentes de un dispositivo (por su llave `sub`).
     * Es lo que significa «quitar el dispositivo»: revocar por `nonce` retira un papel,
     * no al aparato, que puede tener otros.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async revokeDevice ({ sub }) {
      if (!sub || typeof sub !== 'string') throw new Error('sub (device pubkey) required')
      return removeDevice(sub)
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async revokeDelegation ({ nonce }) {
      if (!nonce || typeof nonce !== 'string') throw new Error('nonce required')
      const rev = loadRevocations()
      rev[nonce] = Date.now()
      saveRevocations(rev)
      const store = loadDelegations()
      if (store[nonce]) { store[nonce].revokedAt = rev[nonce]; saveDelegations(store) }
      return { ok: true, revokedAt: rev[nonce] }
    },

    // `issued` = lo que HOY sirve para entrar. Antes devolvía el almacén entero, revocados
    // incluidos (revocar solo estampa `revokedAt`), así que la consola seguía pintando como
    // activo un cert ya retirado: pulsabas «quitar» y la fila no se movía. Los caducados ya
    // los quita del acta `pruneExpiredDevices` al abrir la bóveda. El histórico retirado va aparte, en `revokedCerts`.
    async listDelegations () {
      const store = loadDelegations(); const rev = loadRevocations()
      const all = Object.values(store).sort((a, b) => (b.iat || 0) - (a.iat || 0))
      return {
        issued: all.filter((d) => !d.revokedAt && !rev[d.nonce]),
        revokedCerts: all.filter((d) => d.revokedAt || rev[d.nonce]),
        revoked: Object.keys(rev).map(nonce => ({ nonce, revokedAt: rev[nonce] }))
      }
    },

    // ----- perfiles (multi-perfil por dispositivo) -----
    // Cambiar/crear setea el perfil activo; la app RECARGA la página y re-inicializa con él
    // (no reactivo, por diseño). Las apps abiertas conservan el perfil con el que cargaron.
    /**
     * Los perfiles de este dispositivo, para el conmutador. Incluye el AVATAR de cada uno:
     * sin él, la lista caía siempre al identicon automático y tu foto no aparecía —aunque la
     * hubieras subido— porque el avatar vive en el `me` de cada perfil, no en el registro.
     */
    async listProfiles () {
      // LAS BÓVEDAS DE CADA PERFIL, para que una pantalla deje elegir a cuál hablarle antes de
      // nada, aunque sea de otro perfil (vault.dotrino.com/vault, dueño 2026-10-26). Salen del
      // ACTA de cada uno, que está en claro en el kv igual que el cert de abajo: es un documento
      // firmado y no un secreto. Solo lectura: no se cambia el activo ni se firma nada.
      //
      // Y LA DEL CERTIFICADO (2026-10-27: «solo muestra los vaults de la cuenta activa»). El acta de
      // un perfil que no está activo es la copia de la última vez que lo estuvo, y puede ser de
      // antes de que su bóveda nombrara su llave de comunicación: ese perfil salía sin ninguna. El
      // papel de este aparato lo firmó su bóveda y dice cuál es (`master`), así que esa entra
      // siempre; sin llave de comunicación conocida (`comm: null`), se le habla por la cuenta.
      //
      // SOLO LAS DE SU CUENTA (2026-10-27: «las bóvedas de otros perfiles se listan en el perfil que
      // no le corresponde»). Un acta guardada que no nombra la llave del propio perfil no es la de
      // su cuenta —una copia cruzada o de antes—, y sus bóvedas no son de ese perfil: no se listan.
      // Lo mismo el papel: solo vale el que se emitió para la llave de ese perfil.
      /** @param {string} pid @param {string | null} mine @param {string | null} certMaster */
      const vaultsOf = async (pid, mine, certMaster) => {
        if (!mine) return []
        /** @type {import('./acta.js').ActaMember[]} */
        let members = []
        try {
          const raw = pid === currentPid ? kv.getItem(ACTA_STORAGE) : rawKv.getItem(`dotrino.identity.p.${pid}.acta`)
          members = (raw ? JSON.parse(raw) : null)?.members || []
        } catch (_) { members = [] }
        if (!members.some((m) => m.pub === mine)) members = []
        /** @type {Array<{ comm: string | null, master: string, id: string, label: string }>} */
        const out = await Promise.all(members.filter((m) => m.cn === Acta.VAULT_CN && m.vault).map(async (m) => {
          const owner = members.find((x) => x.pub === m.vault)
          const master = /** @type {string} */ (m.vault)
          return { comm: m.pub, master, id: await Acta.memberId(master), label: owner?.label || '' }
        }))
        if (certMaster && !out.some((v) => v.master === certMaster)) {
          // Un papel con una maestra ilegible no puede tumbar la lista entera, que es el menú de
          // perfiles de todas las apps: esa bóveda no sale, y se dice.
          let id = null
          try { id = await Acta.memberId(certMaster) } catch (e) { console.warn(`[identity] profile ${pid}: the vault named by its certificate is not a key (${/** @type {any} */ (e).message})`) }
          if (id) out.push({ comm: null, master: certMaster, id, label: members.find((x) => x.pub === certMaster)?.label || '' })
        }
        return out
      }
      return Promise.all(loadProfiles().map(async (p) => {
        let avatar = null
        try {
          const raw = p.id === currentPid ? JSON.stringify(me || null) : rawKv.getItem(`dotrino.identity.p.${p.id}.me`)
          const m = raw ? JSON.parse(raw) : null
          if (m && typeof m.avatar === 'string') avatar = m.avatar
        } catch (_) {}
        // QUÉ PERFIL ESTÁ CONECTADO A UNA BÓVEDA, Y CUÁL APRUEBA.
        //
        // Con varios perfiles en el mismo aparato, el pedido que timbra el teléfono es de
        // UNO de ellos, y puede no ser el activo. Sin esto la pantalla de Pedidos abría con
        // el que hubiera y decía «este aparato no aprueba pedidos» — falso: el que aprueba
        // era otro perfil, y no había forma de saber cuál.
        //
        // Se lee el CERT de cada perfil, que está en claro en el kv (no es un secreto: dice
        // qué puede hacer este aparato, no cómo). Es solo lectura y no hace falta la llave
        // del otro perfil, así que no se cambia el activo ni se firma nada.
        let vault = false; let approve = false; let certMaster = null
        try {
          const raw = p.id === currentPid ? kv.getItem(VAULT_CERT_STORAGE) : rawKv.getItem(`dotrino.identity.p.${p.id}.vault.cert`)
          const v = raw ? JSON.parse(raw) : null
          vault = !!v?.cert
          approve = vault && (v.cert.scope || []).includes('vault:approve')
          if (vault && typeof v.master === 'string' && v.cert.sub === (p.id === currentPid ? publickeyJwkStr : p.pubkey)) certMaster = v.master
        } catch (_) {}
        // Un inicio de sesión con contraseña se enseña como lo que es: el menú del botón de
        // perfil pone su «Salir» al lado, que es lo único que lo cierra desde aquí.
        const login = loginMetaOf(p.id)
        return {
          id: p.id, name: p.name || '', pubkey: p.pubkey || null, avatar, current: p.id === currentPid,
          pendingJoin: !!p.pendingJoin, vault, approve, vaults: await vaultsOf(p.id, p.id === currentPid ? publickeyJwkStr : (p.pubkey || null), certMaster),
          ...(login ? { login: { user: login.user, address: login.address, volatile: !!login.volatile } } : {})
        }
      }))
    },
    async currentProfile () {
      /** @type {Partial<ProfileEntry>} */
      const e = loadProfiles().find((p) => p.id === currentPid) || {}
      return { id: currentPid, name: e.name || me?.nickname || '', pubkey: publickeyJwkStr }
    },
    /**
     * Crea una cuenta más en este dispositivo, con su propia llave.
     *
     * `forVault: true` la marca como **nacida para adoptar** la cuenta de una bóveda
     * (camino B): es el único permiso que acepta `joinProfile`, y se consume al unirse.
     * Sin la marca, la cuenta es de este dispositivo y nadie se la puede llevar.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async createProfile ({ name, forVault = false } = {}) {
      const pid = 'p' + crypto.randomUUID().slice(0, 8)
      // `from`: de qué cuenta se venía. Solo se anota en la que nace para una bóveda, y es
      // lo que deja volver a casa si el emparejamiento no llega a término —también cuando
      // se cortó por lo bruto (cerrar la pestaña) y quien limpia es el arranque siguiente.
      const from = currentPid
      await openProfileInMemory(pid)
      me = { publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr, nickname: String(name || '').slice(0, 40) }
      saveMe(me)
      const list = loadProfiles()
      list.push({ id: pid, name: me.nickname, pubkey: publickeyJwkStr, ...(forVault ? { pendingJoin: true, ...(from ? { from } : {}) } : {}) })
      saveProfiles(list)
      await ensureActa(me.nickname) // el perfil nuevo nace con su acta (él mismo es el master)
      return { id: pid, name: me.nickname, pubkey: publickeyJwkStr, pendingJoin: !!forVault }
    },
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async switchProfile ({ id } = {}) {
      if (!loadProfiles().find((p) => p.id === id)) throw new Error('profile does not exist')
      // Una cuenta volátil no puede ser «la activa» de este navegador: vive en la memoria de
      // esta pestaña y no sobreviviría a la recarga que viene justo después.
      if (volatilePids.has(id)) {
        throw Object.assign(new Error('that account only lives in this tab'), { code: 'volatile-profile' })
      }
      // Y cambiarse DESDE una volátil es dejarla: se suelta la plaza en la bóveda en vez de
      // dejar un inicio de sesión abierto sin nadie dentro.
      if (volatilePids.has(currentPid)) { try { await handlers.logoutLogin({}) } catch (_) {} }
      rawKv.setItem(CURRENT_STORAGE, id) // la app recarga la página → re-init con el nuevo perfil
      return { id }
    },
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async renameProfile ({ id, name } = {}) {
      const list = loadProfiles(); const e = list.find((p) => p.id === (id || currentPid))
      if (!e) throw new Error('profile does not exist')
      e.name = String(name || '').slice(0, 40); saveProfiles(list)
      if (e.id === currentPid) { me = { ...(me || {}), nickname: e.name }; saveMe(me) }
      return { id: e.id, name: e.name }
    },
    /**
     * BORRAR UNA CUENTA, también la activa y también la única (dueño, 2026-10-05): borrar tu
     * cuenta desde la app es un derecho del usuario, y la App Store lo exige (norma 5.1.1(v)).
     * La alerta es de la INTERFAZ, que pregunta antes. Si era la activa, `current` dice cuál
     * queda, y la app tiene que RECARGAR; si no queda ninguna, el arranque estrena una nueva
     * y vacía (ver `purgeProfile`).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async deleteProfile ({ id } = {}) {
      if (!loadProfiles().find((p) => p.id === id)) throw new Error('profile does not exist')
      const wasCurrent = id === currentPid
      return { ...(await purgeProfile(id)), wasCurrent }
    },

    // ----- ENTRAR CON USUARIO Y CONTRASEÑA -----

    /**
     * ENTRAR en un aparato de tu cuenta desde un navegador que no te conoce, con
     * `nombre@AB12-CD34-EF56` y la contraseña. Al volver, ESTE navegador es ese aparato y la
     * app tiene que RECARGAR, como con cualquier cambio de cuenta.
     *
     * `remember: false` (lo normal en un equipo prestado) deja la cuenta en MEMORIA: se va
     * al cerrar o recargar esta pestaña, y el disco de esa máquina queda como estaba. Con
     * `true` se guarda como cualquier otra cuenta de este navegador —la llave como
     * `CryptoKey` no extraíble, nunca en claro— hasta que salgas.
     *
     * La contraseña NO viaja: lo que viaja son los mensajes de OPAQUE, que no la llevan ni
     * dejan adivinarla (`@dotrino/vault/login-client`).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async loginWithPassword ({ address, password, remember = false, label = '', proxyUrl = null } = {}) {
      const url = proxyUrl || DEFAULT_PROXY
      const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
      const { loginWithPassword: entrar } = await import(/* @vite-ignore */ `${PILAR_VAULT}/login-client`)
      const client = new WebSocketProxyClient({ url, enableWebRTC: false, autoReconnect: false, inbox: false })
      await client.connect()
      let entrada
      try {
        entrada = await entrar({ transport: client, address, password, label })
      } finally { try { client.close() } catch (_) {} }
      return adoptLogin(entrada, { remember, proxy: url })
    },

    /**
     * SALIR del inicio de sesión con contraseña: se le dice a la bóveda que suelte la plaza
     * y la cuenta desaparece de este navegador. Sin `id`, el activo.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async logoutLogin ({ id = null } = {}) {
      const pid = id || currentPid
      const meta = loginMetaOf(pid)
      if (!meta) throw Object.assign(new Error('that account was not entered with a password'), { code: 'not-a-login' })
      if (pid !== currentPid) throw Object.assign(new Error('switch to that account before leaving it'), { code: 'not-current' })
      const avisado = await closeLoginOn(meta)
      if (volatilePids.has(pid)) {
        const r = await dropVolatile(pid)   // borra la cuenta entera, llaves incluidas
        return { ok: true, told: avisado.ok, current: r.current }
      }
      const r = await purgeProfile(pid)
      if (r.current && r.current !== pid) await openProfileInMemory(r.current)
      return { ok: true, told: avisado.ok, current: r.current }
    },

    // ----- ACTA DE PERFIL -----
    // Quién es de este perfil y qué puede hacer cada uno. Solo el master sella; los demás
    // adoptan. Ver `dotrino-vault/docs/acta-de-perfil.md`.

    async profileActa () {
      const acta = loadActa()
      if (!acta) return null
      return { acta, isMaster: amMaster(), myCaps: Acta.effectiveCaps(acta, publickeyJwkStr, loadRenounces()) }
    },

    /**
     * LA CADENA DE SELLADORES, para mandarla junto con una firma.
     *
     * Es lo que deja a un EXTRAÑO comprobar que quien firmó habla por esta identidad, sin
     * preguntarle a nadie: `[génesis, …cambios de sellador…, acta actual]`. No son todas
     * las actas —eso crecería con cada emparejamiento— sino solo los eslabones donde
     * cambió quién sella, que casi nunca pasa. Lo normal es longitud 1: el génesis.
     *
     * Una cuenta de una sola bóveda devuelve SIEMPRE eso y nada más, y no puede quedarse
     * obsoleta: su conjunto de selladores no puede cambiar, porque el único no puede
     * quitarse a sí mismo y no hay otro que se lo quite.
     *
     * SIN GÉNESIS, la cadena es `[acta actual]` y vale igual mientras la actual esté firmada
     * por la llave del perfil: la raíz la ancla esa llave, no el número 1 (`verifySealerChain`).
     * Pasa en las cuentas anteriores a v5, cuyo génesis se podó sin la marca de eslabón.
     */
    async sealerChain () { return sealerChain() },

    /**
     * Quien sella sobres de secretos (la bóveda) registra aquí cómo estrenar su LLAVE DE
     * SELLADO: una función que crea el par, se guarda la privada y devuelve la pública. Se
     * llama al sellar cada acta, que es cuando esa llave rota (§8.9).
     *
     * Es opt-in a propósito: una identidad de navegador no sella nada, y un acta sin llave
     * de sellado es perfectamente válida.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    setSealKeyProvider ({ provider } = {}) {
      sealKeyProvider = typeof provider === 'function' ? provider : null
      return { ok: true, set: !!sealKeyProvider }
    },

    /**
     * Estrena la llave de sellado sin tocar a nadie más: pide una al proveedor y la nombra
     * en un acta nueva. Es lo que hace la bóveda al arrancar si el acta no tiene llave, o
     * si la que nombra no es suya (el disco se restauró, otro master la puso…).
     */
    async rotateSealKey () {
      if (!sealKeyProvider) throw new Error('this identity does not seal envelopes')
      const acta = await sealChanges([])
      return { ok: true, seq: acta.seq, sealPub: acta.sealPub }
    },

    /**
     * La llave con la que se firmaron los sobres de un acta dada. Para VERIFICARLOS.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    sealKeyAt ({ seq, vault = null } = {}) {
      return Acta.sealKeyAt(loadActa(), seq, vault)
    },

    async profileMembers () {
      const acta = loadActa()
      if (!acta) return { members: [], profileId: null, seq: 0, sealers: [] }
      const pend = loadRenounces()
      const members = await Promise.all(acta.members.map(async (m) => ({
        pub: m.pub,
        id: await Acta.memberId(m.pub),
        label: m.label || '',
        cn: m.cn || null,
        isService: !!m.cn,
        caps: Acta.effectiveCaps(acta, m.pub, pend),
        addedAt: m.addedAt || null,
        // Dónde corre, según dijo al emparejarse (`machine.js`). `null` si entró antes.
        machine: m.machine || null,
        // Si es la llave de comunicación de una bóveda, la maestra de ESA bóveda.
        vault: m.vault || null,
        isMe: m.pub === publickeyJwkStr,
        isMaster: Acta.canSeal(acta, m.pub),
        // La llave de CIFRADO del miembro y, derivado, si se le puede envolver algo.
        // Sale en la proyección porque sin ella ninguna interfaz (CLI, TUI, consola)
        // puede decir «a este aparato no se le puede escribir», y ese silencio es
        // justo el que hace que un secreto no llegue y nadie sepa por qué.
        encPub: m.encPub || null,
        canSeal: !!m.encPub
      })))
      return { members, profileId: acta.profileId, seq: acta.seq, sealers: Acta.sealersOf(acta), updatedAt: acta.updatedAt }
    },

    async myMembership () {
      const acta = loadActa()
      if (!acta) return { inProfile: false }
      const m = acta.members.find((x) => x.pub === publickeyJwkStr)
      return {
        inProfile: !!m,
        profileId: acta.profileId,
        seq: acta.seq,
        isMaster: Acta.canSeal(acta, publickeyJwkStr),
        caps: Acta.effectiveCaps(acta, publickeyJwkStr, loadRenounces()),
        id: m ? await Acta.memberId(m.pub) : null
      }
    },

    async isMaster () { return amMaster() },

    /**
     * Registra la llave de CIFRADO de un miembro ya admitido (solo el master).
     *
     * Es la alternativa a expulsarlo y volver a admitirlo: un servicio re-enrolado
     * estrena pubkey, y su cajón de variables va indexado por la vieja, así que
     * arrancaría sin configuración y sin decirlo. Esto le pone la llave sin moverle
     * nada más.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setMemberEncPub ({ pub, encPub } = {}) {
      const acta = await sealChanges([{ op: 'encpub', pub, encPub }])
      return { ok: true, seq: acta.seq }
    },

    /**
     * Admite un miembro (solo el master). El cert lo emite quien llama, antes o después.
     * `continuity`: si esa identidad ya existía por su cuenta, su puente firmado (F3).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async admitMember ({ pub, encPub = null, label = '', cn = null, caps = null, cert = null, continuity = null, machine = null, vault = null } = {}) {
      // `cn`: si viene, este miembro es un SERVICIO: abre el cajón de secretos de ESE nombre
      // por llevarlo, sin permiso aparte, y no ve nada más del usuario. Sin `cn` es un dispositivo.
      const finales = caps || (cn ? [] : ['store', 'read'])
      // Que entre al perfil incluye poder LEER lo que ya hay: se le envuelve la clave
      // vigente (no hace falta rotar; rotar es para cuando alguien SALE).
      //
      // EN LA MISMA ACTA que la admisión (dueño, 2026-09-26: nada de actas inútiles). Antes
      // se sellaba una para admitir y otra para envolver, y cada acta es un aviso a todos
      // los aparatos. La envoltura solo necesita la llave de cifrado del que entra, que ya
      // viene aquí. Si no se puede envolver (sin clave propia, sin `encPub`), entra igual y
      // `wrapped` lo dice — lo mismo que antes.
      let wrap = null
      try {
        const mine = encPub ? await myCek() : null
        if (mine) wrap = { op: 'wrap', gen: mine.gen, pub, wrap: await Content.wrapForMember({ cek: mine.cek, memberEncPub: encPub }) }
      } catch (_) { wrap = null }
      const acta = await sealChanges([{ op: 'admit', member: { pub, encPub, label, cn, caps: finales, cert, continuity, machine, ...(vault ? { vault } : {}) } }, ...(wrap ? [wrap] : [])])
      return { ok: true, seq: acta.seq, wrapped: !!wrap }
    },

    /**
     * DE QUÉ BÓVEDA ES una llave de comunicación (`vault`: su maestra). La pone la propia
     * bóveda a la llave que entró antes de existir el campo; sin él, con dos bóvedas en la
     * cuenta no hay forma de escribirle a una sola.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setMemberVault ({ pub, vault } = {}) {
      const acta = await sealChanges([{ op: 'vault', pub, vault }])
      return { ok: true, seq: acta.seq }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async setCaps ({ pub, caps } = {}) {
      const acta = await sealChanges([{ op: 'caps', pub, caps }])
      return { ok: true, seq: acta.seq }
    },

    /**
     * LOS PERMISOS DE VARIOS APARATOS EN UNA SOLA ACTA (dueño, 2026-09-26). Editar tres
     * aparatos eran tres actas y tres avisos; ahora el borrador entero se sella de golpe.
     * `changes`: `[{ pub, caps }]`, cada `caps` la lista COMPLETA de ese aparato.
     * @param {{ changes?: Array<{ pub: string, caps?: string[], cn?: string | null }> }} [args]  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setCapsMany ({ changes } = {}) {
      if (!Array.isArray(changes) || !changes.length) throw new Error('setCapsMany: no changes')
      // `cn` (opcional): DISPOSITIVO O SERVICIO. Un texto lo hace servicio de ese cajón;
      // `null`, dispositivo; sin la clave, no se toca. Va en la misma acta que los permisos.
      // De servicio a dispositivo se le envuelve la clave de contenido vigente, como al
      // admitirlo: un aparato tuyo lee lo tuyo.
      const acta0 = loadActa()
      const list = []
      let wrapped = 0
      for (const { pub, caps, cn } of changes) {
        if (Array.isArray(caps)) list.push({ op: 'caps', pub, caps })
        if (cn === undefined) continue
        list.push({ op: 'cn', pub, cn })
        const m = (acta0?.members || []).find((x) => x.pub === pub)
        if (cn === null && m?.cn && m.encPub) {
          const mine = await myCek()
          if (mine) {
            list.push({ op: 'wrap', gen: mine.gen, pub, wrap: await Content.wrapForMember({ cek: mine.cek, memberEncPub: m.encPub }) })
            wrapped++
          }
        }
      }
      if (!list.length) throw new Error('setCapsMany: no changes')
      const acta = await sealChanges(list)
      return { ok: true, seq: acta.seq, wrapped }
    },

    /**
     * RENOMBRA un miembro (el nombre con el que lo reconoces). Se escribe en el acta y
     * TAMBIÉN en la delegación: son dos registros distintos —el acta dice quién es del
     * perfil, las delegaciones qué certs se emitieron— y las listas de dispositivos leen
     * la segunda, así que tocar solo una deja el nombre viejo a la vista.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setLabel ({ pub, label } = {}) {
      const limpio = String(label || '').slice(0, 60)
      const acta = await sealChanges([{ op: 'label', pub, label: limpio }])
      const store = loadDelegations()
      let tocadas = 0
      for (const d of Object.values(store)) { if (d.sub === pub) { d.label = limpio; tocadas++ } }
      if (tocadas) saveDelegations(store)
      return { ok: true, seq: acta.seq, label: limpio, delegations: tocadas }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async removeMember ({ pub } = {}) {
      return removeDevice(pub)
    },

    /**
     * Traspasa el master a otro miembro. Admitir y nombrar van en el MISMO seq: el nuevo
     * sellador tiene que ser miembro para poder serlo, y así no hay ventana intermedia.
     * Cubre igual dispositivo → bóveda y bóveda → bóveda (mudarse de PC).
     */
    /**
     * CEDER EL MANDO = CONCEDER `sella`. Ya no hay traspaso: sellar es un permiso, así que
     * «pasarle el mando a otro» es dárselo, y punto. Lo que ANTES hacía esto —dejar de
     * poder sellar uno mismo, en el mismo acto— ya no se puede: nadie se quita el sello a
     * sí mismo (dejaría un acta que él firma sin poder firmarla). Si quieres salir, se lo
     * pides al otro cuando ya pueda sellar.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async handoverMaster ({ to, member = null } = {}) {
      const changes = []
      const acta0 = loadActa()
      if (member) changes.push({ op: 'admit', member: { ...member, pub: to, caps: [...(member.caps || []), 'sealer'] } })
      else {
        const m = (acta0?.members || []).find((x) => x.pub === to)
        if (!m) throw new Error('handover: the new sealer must be a member (admit them in the same change)')
        changes.push({ op: 'caps', pub: to, caps: [...new Set([...(m.caps || []), 'sealer'])] })
      }
      const acta = await sealChanges(changes)
      return { ok: true, seq: acta.seq, sealers: Acta.sealersOf(acta) }
    },

    /**
     * RENUNCIA (§2.2): este dispositivo se quita capacidades a sí mismo. No pasa por el
     * master —por eso funciona con la bóveda apagada, que es justo cuando hace falta (te
     * robaron el aparato)— y solo puede QUITAR, así que cualquiera puede honrarla.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async renounceCaps ({ caps } = {}) {
      const acta = loadActa()
      if (!acta) throw new Error('this profile has no record yet')
      // SELLAR NO SE RENUNCIA. Es la misma auto-amputación que el acta ya impide, por otra
      // puerta: la renuncia es unilateral y no pasa por nadie, así que sin esto un
      // sellador podría dejarse —o dejar a la cuenta— sin nadie que pueda volver a sellar,
      // y eso no tiene marcha atrás. Que te lo quite otro sellador, que sí puede.
      if ((Array.isArray(caps) ? caps : [caps]).includes('sealer')) {
        throw new Error('sealing cannot be renounced: ask another sealer to take it from you')
      }
      const record = await Acta.makeRenounce({ member: publickeyJwkStr, caps, privateKey: masterKey() })
      const pend = loadRenounces().filter((r) => r.member !== publickeyJwkStr)
      pend.push(record)
      saveRenounces(pend)
      emitVault({ phase: 'renounced', caps: record.caps })
      // Y se le MANDA a la bóveda para que la selle en el acta. Sin esto la renuncia solo
      // valía aquí dentro: la bóveda seguía teniendo escrito que este aparato puede firmar
      // y le seguía aceptando peticiones. Best-effort: si la bóveda está apagada, la
      // renuncia ya está en pie localmente (para eso no necesita a nadie) y se reintenta
      // la próxima vez que se renuncie.
      const v = loadVaultCert(); const dev = loadVaultDevice()
      if (v?.cert && dev) {
        remoteRenounce({ acta: loadActa(), master: v.master, proxy: v.proxy, device: dev, cert: v.cert, record })
          .catch(() => {})
      }
      // Si además soy el master, la absorbo ya en el acta.
      if (amMaster()) { try { await sealChanges([{ op: 'renounce', record }]) } catch (_) {} }
      return { ok: true, record, caps: Acta.effectiveCaps(loadActa(), publickeyJwkStr, loadRenounces()) }
    },

    /**
     * Absorbe en el acta una renuncia ajena ya verificada (solo el master).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async absorbRenounce ({ record } = {}) {
      if (!(await Acta.verifyRenounce(record))) throw new Error('invalid renounce: the signature is not the member own')
      const acta = await sealChanges([{ op: 'renounce', record }])
      return { ok: true, seq: acta.seq }
    },

    /**
     * La clave de contenido de este perfil, ya abierta con la llave de cifrado de este
     * dispositivo. `null` si todavía no te la han envuelto (o si te expulsaron).
     */
    async contentKey () { return myCek() },

    /**
     * Cifra algo con la clave de contenido del perfil. Devuelve el sobre MARCADO
     * `{ t: 'dotrino-cek', gen, iv, ct }` (la marca deja a la bóveda reconocerlo y volver a
     * cerrarlo al rotar). La llave privada de cifrado NUNCA sale de aquí.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async sealContent ({ plaintext } = {}) {
      const mine = await myCek()
      if (!mine) throw new Error('this device does not hold the profile content key yet')
      return Content.sealAccount({ cek: mine.cek, gen: mine.gen, plaintext: String(plaintext) })
    },

    /**
     * Abre un sobre SELLADO A ESTE APARATO: primero la envoltura de la llave —con la
     * privada de cifrado de este dispositivo, que nunca sale de aquí— y con ella el sobre.
     *
     * Es lo que deja a un aparato de administración VER un secreto de la bóveda **sin
     * teclear ninguna contraseña** (§8.2 de `dotrino-vault/docs/secretos-sellados.md`):
     * la capacidad de leer deja de ser una frase que se escribe en cualquier parte y pasa
     * a ser una llave que no se mueve del aparato.
     *
     * Distinto de `openContent`, que usa el llavero del PERFIL (el contenido del usuario);
     * aquí la envoltura viene suelta, del llavero de un cajón de secretos.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async openSealedValue ({ wrap, envelope } = {}) {
      if (!wrap || !envelope) throw new Error('openSealedValue: missing the wrap or the envelope')
      const cek = await Content.openWrap({ wrap, myEncPrivateKey: encKeypair.privateKey })
      return Content.decryptWithCek({ cek, envelope })
    },

    /**
     * RE-ENVUELVE para otro miembro una llave que este aparato ya puede abrir.
     *
     * Es lo que permite completar a un aparato que entró tarde **sin la frase del
     * perfil y sin que la bóveda tenga que abrir nada**: quien administra ya tiene su
     * envoltura de ese cajón —por eso puede pulsar «Ver»—, así que abre la llave con la
     * suya, que no sale de este dispositivo, y la vuelve a envolver para la pública del
     * recién llegado.
     *
     * No regala nada: quien hace esto ya podía leer ese cajón, y a quien se lo entrega
     * es a alguien que el ACTA —firmada por la maestra— ya reconoce como miembro. La
     * autorización es el acta; esto solo es el sobre.
     *
     * @param {{ wrap?: any, encPub?: string }} [o] `wrap`: mi envoltura · `encPub`: la
     *   pública de cifrado del miembro al que hay que envolvérsela. Llega sin comprobar.
     * @returns {Promise<any>} la envoltura nueva, para que la bóveda la guarde.
     */
    async rewrapFor ({ wrap, encPub } = {}) {
      if (!wrap || !encPub) throw new Error('rewrapFor: missing the wrap or the recipient key')
      const cek = await Content.openWrap({ wrap, myEncPrivateKey: encKeypair.privateKey })
      return Content.wrapForMember({ cek, memberEncPub: encPub })
    },

    /**
     * Abre un sobre de contenido con el llavero del perfil (todas las generaciones).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async openContent ({ envelope } = {}) {
      return Content.decryptWithKeyring({
        envelope, keyring: loadActa()?.keyring, myPub: publickeyJwkStr, myEncPrivateKey: encKeypair.privateKey
      })
    },

    /**
     * Rota la clave de contenido: generación nueva envuelta solo a los miembros de ahora.
     * Corta el acceso al contenido FUTURO de quien ya no está; lo que ya leyó, ya lo leyó.
     */
    async rotateContentKey () {
      const r = await rotateCek()
      return { ok: true, ...r }
    },

    /**
     * Las actas que este master conserva desde `sinceSeq` (sin incluirla), para que un
     * miembro que volvió pueda comprobar el encadenamiento. Vacío si se salió de la ventana.
     *
     * SOLO SE MANDA CUANDO HACE FALTA, que es casi nunca. `canAdopt` adopta el acta actual
     * DE UN SALTO —sin mirar un solo eslabón— siempre que la haya sellado quien el que
     * pregunta tiene por sellador; el `prev` solo se comprueba cuando la nueva es contigua,
     * donde por definición no hay cadena que mandar. El único caso en que los eslabones
     * resuelven algo es un TRASPASO de master durante el hueco: ahí el acta actual la firmó
     * alguien que él no conoce, y el acta del traspaso —firmada por el sellador que sí
     * conocía— es el puente.
     *
     * No es una optimización cosmética: cada acta es un snapshot COMPLETO de los miembros
     * (~940 bytes por miembro), así que la ventana crece con cambios × miembros y llegó a
     * pesar 991 KB de una respuesta de 1,03 MB. El proxio corta el frame a 1 MB, cerraba la
     * conexión de la bóveda con un 1009 y la dejaba muda para TODO el ecosistema, sin un
     * solo log de su lado (2026-08-24: el bot social dejó de publicar y eco se quedó sin un
     * eco que mostrar).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async actaHistory ({ sinceSeq = 0 } = {}) {
      const cur = loadActa()
      if (!cur || !(cur.seq > sinceSeq)) return { chain: [], window: ACTA_WINDOW }
      const hist = loadHistory()
      const mine = hist.find((a) => a.seq === sinceSeq) || null
      // Sin acta previa (`sinceSeq` 0, un agente headless) se adopta la actual por
      // «sin-acta-previa». Y si la suya se salió de la ventana, la cadena tampoco encadena
      // hasta ella: en los dos casos, mandarla es tirar cientos de KB por el transporte.
      if (!mine) return { chain: [], window: ACTA_WINDOW }
      // Puede dar el salto él solo: el sellador no cambió.
      // Si quien selló la última YA podía sellar en el acta que tiene el otro, el salto lo
      // da él solo: no hace falta mandarle los eslabones. Antes esto comparaba contra el
      // campo `sealer`; ahora se le pregunta al permiso, que es lo mismo con un solo
      // sellador y lo correcto con varios.
      if (Acta.canSeal(mine, cur.sealedBy)) return { chain: [], window: ACTA_WINDOW }
      const all = [...hist.filter((a) => a.seq > sinceSeq), cur]
      return { chain: all.sort((a, b) => a.seq - b.seq), window: ACTA_WINDOW }
    },

    /**
     * LOS QUE ESTUVIERON Y YA NO ESTÁN: las llaves de las actas que guarda la ventana del
     * historial (`ACTA_WINDOW`) que el acta actual ya no nombra. La bóveda les contesta, solo
     * a ellos y solo con su aviso de expulsión, para que se borren aunque no les llegara.
     * Fuera de la ventana no se sabe nada, y no se inventa.
     */
    async pastMembers () {
      const cur = loadActa()
      if (!cur) return { members: [] }
      const now = new Set((cur.members || []).map((m) => m.pub))
      const seen = new Map()
      // SOLO LA VENTANA: el historial guarda además los eslabones de la cadena de selladores
      // (el génesis, para siempre), y esos no cuentan.
      const ventana = loadHistory().filter((a) => a?.seq !== cur.seq && a?.seq > cur.seq - ACTA_WINDOW)
      for (const a of ventana) {
        for (const m of (a?.members || [])) {
          if (!m?.pub || now.has(m.pub)) continue
          if (!seen.has(m.pub) || a.seq > seen.get(m.pub)) seen.set(m.pub, a.seq)
        }
      }
      return { members: [...seen].map(([pub, lastSeq]) => ({ pub, lastSeq })) }
    },

    /**
     * MI tarjeta de perfil: lo mínimo que se le pasa a un contacto para que pueda cifrarme a
     * todos mis dispositivos (perfil, versión y llaves de cifrado). Sin etiquetas, sin
     * permisos, sin certificados: lo demás no es asunto de nadie.
     */
    async profileCard () { return loadActa()?.card || null },

    /**
     * Guarda la tarjeta de OTRA persona en su ficha de contacto. La primera vez se acepta
     * (es el mismo criterio con el que agregaste el contacto); después solo si no retrocede
     * y la firmó el mismo master. Si el master cambió, se avisa en vez de aceptarlo callando.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async adoptPeerCard ({ card } = {}) {
      if (!card?.profileId) throw new Error('invalid card')
      const peers = await freshPeers()
      const prev = peers[card.profileId]?.card || null
      const r = await Acta.canAdoptCard({ card, current: prev })
      if (!r.adopt) return { adopted: false, reason: r.reason, devices: (prev?.keys || []).length }
      upsertPeer(card.profileId, { card, profileId: card.profileId })
      return { adopted: true, reason: r.reason, devices: card.keys.length }
    },

    /**
     * Adopta un acta que llega de otro miembro (gana el seq mayor; a igual seq, el traspaso).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async adoptActa ({ acta } = {}) { return adoptActa(acta) },

    /**
     * Adopta una cadena completa (para ponerse al día tras estar apagado).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async adoptActaChain ({ chain } = {}) { return adoptChain(chain) },

    /**
     * Se pone al día por la cadena de selladoras (`adoptSealerChainNow`).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async adoptActaBySealerChain ({ sealerChain } = {}) { return adoptSealerChain(sealerChain) },

    /**
     * Completa el historial con las actas que falten detrás de la vigente (`fillHistoryNow`).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async fillActaHistory ({ actas } = {}) { return fillHistory(actas) },

    /**
     * Las últimas actas que guardo, con la vigente: lo que otra bóveda necesita para rellenar.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async recentActas ({ count = 10 } = {}) {
      const cur = loadActa()
      if (!cur) return { actas: [] }
      return { actas: [...loadHistory().filter((a) => a.seq < cur.seq).slice(-Math.max(0, count - 1)), cur] }
    },

    /**
     * Une este dispositivo al perfil de otra bóveda (solo si aquí no hay nada que perder).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async joinProfile ({ acta } = {}) { return joinProfile(acta) },

    // ----- emparejar ESTE dispositivo con el vault del usuario (Fase 1) -----
    // Genera D aquí dentro (su privada NUNCA sale de la identidad), hace el enroll
    // endurecido por el proxy y guarda el cert. NO cambia signData todavía (Fase 2).
    /**
     * Empareja este dispositivo con una bóveda.
     *
     * `join` dice **de qué cuenta estamos hablando** (V7: la intención es explícita, nunca
     * se adivina):
     *   · `'new'`     → camino B: crea aquí una cuenta más, con llave nueva, y ES ESA la que
     *                   entra al acta de la bóveda. La que estabas usando **no se toca**.
     *                   Con dos frenos, porque una cuenta más solo vale si de verdad es
     *                   otra: si ESTE dispositivo ya tiene la cuenta de esa bóveda, no nace
     *                   ninguna (se re-empareja la que hay, o se avisa con `ALREADY_PAIRED`
     *                   de que vive en otra cuenta de aquí); y si el intento falla, la que
     *                   nació para él se descarta en vez de quedarse de fantasma.
     *   · `'current'` → sigue con la cuenta abierta. Solo vale si nació para adoptar
     *                   (`forVault`) o si ya está emparejada con ESA misma bóveda
     *                   (re-emparejar). En cualquier otro caso falla **antes de tocar la
     *                   red**, en vez de traerse un acta ajena y pisar la tuya.
     *   · `'adopt'`    → camino A: la cuenta que YA vive en este aparato pasa a vivir en la
     *                   bóveda. Sigue siendo la misma cuenta para todo el mundo (mismo
     *                   `profileId`); lo que cambia es quién sella. Solo puede hacerlo el
     *                   master: si esta cuenta ya la manda otra bóveda, no hay nada que
     *                   regalar y falla en voz alta.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async vaultPair ({ qr, label = '', join = 'current', machine = undefined, account = null, requireCaps = null }) {
      if (join === 'adopt') return handlers.vaultAdopt({ qr, label, machine })
      // La cuenta abierta AQUÍ y la que se cree para este intento. `born` es la que hay que
      // tirar si el emparejamiento no llega a término: nació para él y no tiene nada dentro.
      const from = currentPid
      let born = null
      if (join === 'new') {
        // RE-EMPAREJAR NO ES UNA CUENTA MÁS. Volver a esta pantalla con la bóveda que ya te
        // tiene —porque el papel venció, porque lo retiraron, porque se rehízo el
        // emparejamiento— pedía otra cuenta nueva y te dejaba la MISMA cuenta dos veces en
        // el conmutador, con dos llaves distintas metidas en el acta de la bóveda.
        if (qr?.iss && loadVaultCert()?.master === qr.iss) join = 'current'
        else {
          const otra = qr?.iss ? profilePairedWith(qr.iss) : null
          // Y si la que tiene esa bóveda es OTRA cuenta de este mismo dispositivo, tampoco se
          // duplica: cambiar de cuenta exige recargar (multi-perfil no es reactivo), así que
          // esto se dice con código para que la consola ofrezca ir a ella.
          if (otra) {
            throw Object.assign(new Error(`this device already has the account of that vault (profile ${otra.id})`),
              { code: 'ALREADY_PAIRED', detail: { profile: otra.id, name: otra.name || '' } })
          }
          born = await handlers.createProfile({ name: label || me?.nickname || '', forVault: true })
        }
      }
      if (join !== 'new') {
        const yaConEsta = loadVaultCert()?.master === qr?.iss
        if (loadActa() && !isPendingJoin() && !yaConEsta) {
          throw new Error('this device is already using an account: to also use your vault account, create a new account here (the open one is untouched)')
        }
      }
      try {
        return await pairWithVault({ qr, label, machine, account, requireCaps })
      } catch (e) {
        // El intento falló (código vencido, la bóveda dijo que no, se agotó la espera): la
        // cuenta que nació para él se va con él. Si no, cada reintento dejaba una cuenta
        // fantasma —y encima puesta como activa—.
        if (born) await discardBornProfile(born.id, from)
        throw e
      }
    },

    /**
     * CAMINO A — «esta cuenta que tengo aquí, que la guarde mi computadora».
     *
     * La cuenta no se muda ni se copia: sigue siendo la misma (mismo `profileId`, misma
     * reputación, lo mismo firmado). Lo único que cambia es **quién sella el acta**. Este
     * aparato admite a la bóveda como miembro, le envuelve la clave de contenido para que
     * pueda leer lo que ya hay, y le traspasa el mando — los tres cambios en un **único
     * `seq`**, que es la regla que existe justamente para que no haya un momento raro en
     * el que la cuenta tenga dos sellador​es o ninguno.
     *
     * Requisito (§2 del doc): solo puede hacerlo el master. Si esta cuenta ya la manda otra
     * bóveda, este aparato no puede regalar lo que no tiene; el traspaso se hace desde la
     * que manda hoy.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async vaultAdopt ({ qr, label = '', machine = undefined } = {}) {
      const mine = loadActa()
      if (!mine) throw new Error('this device has no account to hand over yet')
      if (!amMaster()) throw new Error('not-the-master: another device or vault is in charge of this account; the handover is done from there')

      const device = { publickey: publickeyJwkStr, privateKey: masterKey() }
      const res = await remoteEnroll({
        qr,
        device,
        intent: 'adopt',
        machine,
        profileId: mine.profileId,
        encPub: encPublickeyJwkStr,
        label: label || me?.nickname || '',
        onChallenge: (c) => emitVault({ phase: 'challenge', deviceId: c.deviceId, code: c.code }),
        // Admitir + envolver + traspasar, en UN solo sello. Se ejecuta cuando la bóveda ya
        // fue aprobada por un humano (el código de 6 dígitos volvió correcto).
        onAdopt: async ({ pub, encPub, label: vlabel }) => {
          /** @type {any[]} */
          const cambios = [{ op: 'admit', member: { pub, encPub, label: vlabel || 'bóveda', caps: ['sign', 'store', 'read'] } }]
          // Sin la clave de contenido envuelta, la bóveda entraría mandando pero sin poder
          // leer nada de lo que guarda la cuenta que acaba de recibir.
          const mine = await myCek()
          if (mine && encPub) {
            const wrap = await Content.wrapForMember({ cek: mine.cek, memberEncPub: encPub })
            cambios.push({ op: 'wrap', gen: mine.gen, pub, wrap })
          }
          cambios.push({ op: 'handover', to: pub })
          return sealChanges(cambios)
        }
      })
      // La bóveda devuelve el acta ya sellada por ella (y con los certs re-emitidos): se
      // adopta por las reglas de siempre (§2.4.1) — encaja porque el sellador es el que
      // este mismo aparato nombró hace un momento.
      // `same-record` = la bóveda guardó exactamente la que este aparato acababa de sellar
      // y no la cambió. No hay nada que adoptar, y es justo lo que se esperaba: el
      // traspaso ya iba dentro de esa acta.
      const r = await adoptActa(res.acta)
      const ok = r.adopted || r.reason === 'same-record'
      emitVault({ phase: 'adopted', master: res.master, seq: res.acta?.seq, ok })
      if (!ok) throw new Error('the vault returned a record that does not fit: ' + r.reason)
      return { ok: true, adopted: true, profileId: mine.profileId, seq: r.seq ?? res.acta?.seq, master: res.master, deviceId: res.deviceId }
    },

    /**
     * Marca este perfil como **nacido para adoptar** la cuenta de otro (la marca que
     * `joinProfile` exige, §5.1). Lo usa la BÓVEDA al abrir un perfil vacío para el camino
     * A: sin la marca, adoptar la cuenta del aparato se leería como pisar una cuenta con
     * datos y se rechazaría, que es exactamente lo que tiene que pasar cuando nadie lo pidió.
     */
    async prepareForAdoption () {
      kv.setItem(PENDING_JOIN_STORAGE, '1')
      const list = loadProfiles()
      const e = list.find((p) => p.id === currentPid)
      if (e) { e.pendingJoin = true; saveProfiles(list) }
      return { ok: true, pending: true }
    },

    /**
     * La página dice dónde corre (`machine.js`); se manda con los pedidos a la bóveda.
     * @param {HandlerParams} [args]  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async setMachine ({ machine } = {}) {
      pageMachine = Acta.cleanMachine(machine)
      return { ok: true }
    },

    async vaultStatus () {
      const v = loadVaultCert()
      if (!v?.cert) return { paired: false }
      maybeRenewVaultCert()
      return { paired: true, deviceId: v.deviceId, master: v.master, proxy: v.proxy, scope: v.cert.scope, seq: v.cert.seq, pairedAt: v.pairedAt }
    },

    async vaultUnpair () {
      kv.removeItem(VAULT_DEVICE_STORAGE)
      kv.removeItem(VAULT_CERT_STORAGE)
      emitVault({ phase: 'unpaired' })
      return { ok: true }
    },

    // Firma DELEGADA: pide a la maestra del vault que firme `payload` (con el cert de
    // este dispositivo). Aditivo y explícito — NO cambia `signData` (que sigue local),
    // así nada se rompe si no estás emparejado o si el vault está apagado.
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async vaultSign ({ payload }) {
      const v = loadVaultCert(); const device = loadVaultDevice()
      if (!v?.cert || !device) throw new Error('this device is not paired with a vault')
      maybeRenewVaultCert()
      try { return await remoteSign({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, payload, onRevoked: wipeVaultLink }) }
      catch (e) { return handleVaultError(e) }
    },

    // Store DELEGADO: lee/escribe el store de hilos+aperturas EN tu vault (con el cert).
    // Reusa el MISMO emparejamiento (no hay un pairing aparte para el store).
    /**
     * Store DELEGADO, CIFRADO de punta a punta. Los argumentos y el resultado viajan
     * cifrados con la clave de contenido del perfil: el proxy transporta pero no ve nada
     * de lo que guardas.
     *
     * Sin la clave NO se manda nada. Antes iba en claro «como antes», y eso era dejar que
     * el proxio leyera el almacén entero justo en el aparato al que todavía no le habían
     * envuelto la clave. Ahora falla con `no-content-key`, que se arregla entrando al
     * perfil desde un aparato que ya la tenga — y se ve, en vez de viajar a la vista.
     * Por lo mismo, una respuesta sin cifrar tampoco se acepta.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async vaultStore ({ method, args, wake = true }) {
      const v = loadVaultCert(); const device = loadVaultDevice()
      if (!v?.cert || !device) throw Object.assign(new Error('this device is not paired with a vault'), { code: 'not-paired' })
      maybeRenewVaultCert()
      const mine = await myCek()
      if (!mine) throw Object.assign(new Error('this device does not hold the profile content key yet'), { code: 'no-content-key' })
      const enc = await Content.encryptWithCek({ cek: mine.cek, gen: mine.gen, plaintext: JSON.stringify(args ?? {}) })
      try {
        // `wake: false` (lo decide el almacén, dueño 2026-10-28): no despierta a la Nube por cada
        // mensaje; solo si lleva más de 24 h sin respaldar, o con el botón de sincronizar.
        const res = await remoteStore({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, method, enc, wake, onRevoked: wipeVaultLink })
        if (!res || typeof res !== 'object' || !res.__enc) {
          throw Object.assign(new Error('the vault replied to the store without encrypting it'), { code: 'vault-reply-unsealed' })
        }
        // LA BÓVEDA CONTESTA CON SU GENERACIÓN, que puede ser más nueva que mi acta (2026-10-27:
        // el navegador del messenger en un acta anterior a la #74 y la bóveda cerrando con la
        // generación 11, que nació en la #74). Solo la página /vault ponía al día el acta, así
        // que fuera de ella el almacén fallaba para siempre. Me pongo al día por el camino de
        // siempre (la lista trae el acta y la cadena de selladoras) y la abro con la que llegue.
        const hasGen = () => (loadActa()?.keyring || []).some((g) => g.gen === res.__enc?.gen && g.wraps?.[publickeyJwkStr])
        if (!hasGen()) {
          const antes = loadActa()?.seq ?? null
          await handlers.listVaultDevices()
          if (!hasGen()) {
            throw Object.assign(new Error(`the vault replied with content key generation ${res.__enc?.gen} and this device, on record #${loadActa()?.seq ?? antes}, does not hold it`), { code: 'content-gen-ahead' })
          }
        }
        return JSON.parse(await Content.decryptWithKeyring({
          envelope: res.__enc, keyring: loadActa()?.keyring, myPub: publickeyJwkStr, myEncPrivateKey: encKeypair.privateKey
        }))
      } catch (e) { return handleVaultError(e) }
    },

    /**
     * EL TRANSPORTE DEL PERFIL (`dotrino-proxy-client/docs/transporte-del-perfil.md`): el TURN
     * y el buzón que la cuenta tiene en su cajón `transport`.
     *
     * El cajón se abre AQUÍ, con la llave de cifrado de este aparato, y a la app solo le sale
     * lo corto: credenciales TURN de 10 min (`ice`), dos URLs firmadas para un objeto nuevo del
     * buzón (`mailbox`) o qué hay configurado (`status`). Las llaves del cajón no salen del iframe.
     *
     * Sin el permiso `transport` en el acta la bóveda no sirve el cajón (`no-transport-permission`).
     * @param {HandlerParams} params
     */
    async vaultTransport ({ op = 'status' } = {}) {
      if (!['status', 'ice', 'mailbox'].includes(op)) throw Object.assign(new Error(`vaultTransport: unknown op "${op}" (status, ice or mailbox)`), { code: 'bad-op' })
      const PT = await import('@dotrino/proxy-client')
      const vars = await transportVars()
      if (op === 'status') return PT.transportStatus(vars)
      if (op === 'ice') {
        const device = loadVaultDevice()
        const who = device ? await pubkeyIdOf(device.publickey).catch(() => 'device') : 'device'
        return PT.iceServersFrom(vars, { who })
      }
      return PT.mailboxUrlsFrom(vars)
    },

    /**
     * CONSOLA REMOTA: administrar el perfil desde este dispositivo (ver
     * `dotrino-vault/docs/consola-remota.md`). Requiere que el cert de este aparato
     * lleve `vault:admin`, que **no se recibe al emparejar**: se concede a mano en la
     * bóveda (`dotrino-vault caps <ID> +admin`).
     *
     * `op`: `pending` · `pair` · `approve` · `reject` · `revoke` · `audit`. Cambiar
     * permisos y traspasar el mando NO están, y no es un olvido: eso sigue siendo del
     * master, en su máquina.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async vaultAdmin ({ op, to = null, ...rest } = {}) {
      const link = adminLink()
      if (!link) throw new Error('this device is not paired with a vault')
      const { v, device } = link
      // A UNA BÓVEDA CONCRETA de la cuenta: `to` es su llave de comunicación (`vault` en el
      // acta). La alojada puede estar dormida y tarda en despertar, así que se le da más tiempo.
      if (to) {
        if (!(loadActa()?.members || []).some((m) => m.pub === to && m.vault)) {
          throw Object.assign(new Error('vaultAdmin: that key is not a vault of this account'), { code: 'not-a-vault' })
        }
        rest = { ...rest, to, timeoutMs: VAULT_WAKE_MS }
      }
      // LAS CONCESIONES (`grants`) traen el comando sellado a este aparato, como los pedidos:
      // se abre aquí, donde está la llave. Lo que no trae nada sellado pasa tal cual.
      /** @param {any} r */
      const opened = async (r) => (Array.isArray(r?.items) ? { ...r, items: await abrirContextos(r.items, currentPid) } : r)
      if (link.self) return opened(await remoteAdmin({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, op, ...rest }))
      maybeRenewVaultCert()
      try { return await opened(await remoteAdmin({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, op, ...rest, onRevoked: wipeVaultLink })) }
      catch (e) { return handleVaultError(e) }
    },

    /**
     * PEDIDOS DE APROBACIÓN: lo que le toca al teléfono cuando un cajón de la bóveda exige
     * el visto bueno por uso. `op`: `approvals` (listar) · `approve` · `deny` (con `id`).
     * Requiere `vault:approve` en el cert, que se concede a mano (`caps <ID> +approve`).
     *
     * `profile` apunta a OTRA cuenta de este mismo dispositivo (ver `vaultApprovalsAll`):
     * sin él es la activa, como siempre.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async vaultApprovals ({ op, id, profile = null, notify } = {}) {
      if (profile && profile !== currentPid) return approvalsDeOtroPerfil(profile, { op, id })
      const link = adminLink()
      if (!link) throw new Error('this device is not paired with a vault')
      const { v, device } = link
      if (link.self) {
        const r = await remoteApproval({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, op, id, notify })
        if (Array.isArray(r?.items)) return { ...r, items: await abrirContextos(r.items, currentPid) }
        return r
      }
      maybeRenewVaultCert()
      /** @param {any} cert */
      const ask = (cert) => remoteApproval({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert, op, id, notify, onRevoked: wipeVaultLink })
      try {
        let r
        try { r = await ask(v.cert) } catch (e) {
          // PAPEL VIEJO: tras `caps <ID> +approve` el papel que tengo no trae `vault:approve`,
          // y si el aviso del acta nueva no llegó (o llegó y el freno de una hora ya había
          // gastado su intento) no se renovaba nunca: el aprobador se quedaba en
          // «unauthorized: scope» para siempre. Se renueva UNA vez y se reintenta; la bóveda
          // decide qué papel toca según SU acta. Un aparato revocado o sin el permiso no se
          // reintenta: renovar no lo arregla y esconder el motivo sería peor.
          const err = /** @type {any} */ (e)
          if (err?.code !== 'unauthorized' || !PAPER_REASONS.has(err.reason)) throw e
          r = await ask(await renovarCert())
        }
        // El comando de cada pedido viene sellado a este aparato: se abre aquí, que es
        // donde está la llave, y sale ya legible.
        if (Array.isArray(r?.items)) return { ...r, items: await abrirContextos(r.items, currentPid) }
        return r
      } catch (e) { return handleVaultError(e) }
    },

    /**
     * LOS PEDIDOS DE TODAS TUS CUENTAS, SIN CAMBIARTE DE CUENTA.
     *
     * El timbre del teléfono no dice a qué perfil llamó —viaja por FCM, o sea por Google, y
     * ahí no se mete nada que identifique al dueño—, así que la pantalla de Pedidos tiene
     * que mirar en todos los que aprueban. Antes lo hacía cambiando el perfil activo y
     * recargando la página una vez por cuenta: funcionaba y era insufrible, porque el avatar
     * y el icono de la app cambiaban dos o tres veces por abrir la pantalla (dueño,
     * 2026-09-10: «rotan los perfiles, cambia el icono y es molesto»).
     *
     * Y era innecesario: **este iframe tiene las llaves de todos los perfiles**. Cada cuenta
     * guarda la suya en el mismo almacén, bajo su propio nombre, y son `CryptoKey` NO
     * EXTRAÍBLES: se puede firmar con ellas sin verlas y sin tocar cuál es la activa. Eso es
     * justo lo que hace falta, y es lo único que se hace aquí.
     *
     * Lo que NO hace, a propósito: no renueva certificados ajenos ni borra enlaces ajenos
     * (eso escribe, y escribir en otra cuenta desde la pantalla de otra es pedir un lío).
     * Mirar es de solo lectura; si el papel de una cuenta está desfasado, se dice y punto.
     *
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     * @returns {Promise<Array<{ profile: string, name: string, current: boolean, items: any[], notices?: any[], error?: string }>>} una entrada por cuenta que
     *   aprueba — con sus pedidos, o con el motivo por el que no se pudo preguntar.
     */
    async vaultApprovalsAll ({ notify } = {}) {
      // La activa sí se pone al día: es la única en la que esta pantalla puede escribir.
      try { maybeRenewVaultCert() } catch (_) {}
      const perfiles = loadProfiles()
      const salida = await Promise.all(perfiles.map(async (p) => {
        // La activa: su emparejamiento, o la bóveda que corre aquí mismo si no tiene otro.
        const propia = p.id === currentPid && !loadVaultCert() ? adminLink() : null
        const v = p.id === currentPid ? (loadVaultCert() || propia?.v || null) : vaultCertOf(p.id)
        if (!v?.cert) return null                                             // sin bóveda: no es asunto suyo
        if (!(v.cert.scope || []).includes('vault:approve')) return null      // no aprueba: tampoco
        const base = { profile: p.id, name: p.name || '', current: p.id === currentPid }
        let device = null
        try { device = p.id === currentPid ? (propia?.device || loadVaultDevice()) : await signerForProfile(p.id) } catch (e) {
          return { ...base, items: [], error: /** @type {any} */ (e)?.code || 'no-key' }
        }
        if (!device) return { ...base, items: [], error: 'no-key' }
        try {
          // `notify` habla de la cuenta ACTIVA: los avisos se suscriben bajo SU llave. De las
          // demás no se dice nada, que no es lo mismo que decir que no.
          const r = await remoteApproval({ acta: actaOfProfile(p.id), master: v.master, proxy: v.proxy, device, cert: v.cert, op: 'approvals', ...(p.id === currentPid ? { notify } : {}) })
          const items = Array.isArray(r?.items) ? await abrirContextos(r.items, p.id) : []
          // Y LOS AVISOS de las últimas 24 h (lo actualizado, lo entregado, los pedidos que se
          // cerraron): se tiraban aquí, y la pantalla de Pedidos no tenía nada que enseñar
          // junto a un aviso que ya había sonado.
          return { ...base, items, notices: Array.isArray(r?.notices) ? r.notices : [] }
        } catch (e) {
          const err = /** @type {any} */ (e)
          return { ...base, items: [], error: err?.code || err?.message || 'error' }
        }
      }))
      return /** @type {Array<{ profile: string, name: string, current: boolean, items: any[], notices?: any[], error?: string }>} */ (salida.filter(Boolean))
    },

    /**
     * PUSH DE LA APP NATIVA: registra el token (FCM/APNs) de este aparato en el proxio,
     * bajo la llave del dispositivo, para que la bóveda pueda «timbrarlo» cuando haya
     * un pedido. La app nativa le pasa el token a la página; la página lo trae aquí.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async registerPush ({ kind = 'fcm', token } = {}) {
      const device = loadVaultDevice()
      if (!device) throw new Error('this device is not paired with a vault')
      if (typeof token !== 'string' || !token) throw new Error('registerPush requires a token')
      const v = loadVaultCert()
      const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
      const client = new WebSocketProxyClient({ url: v?.proxy || 'wss://proxy.dotrino.com', enableWebRTC: false, autoReconnect: false, inbox: false })
      await client.connect()
      try {
        await client.registerPushToken({
          publicKey: device.publickey, token, kind,
          sign: async (data) => (await signWithDevice({ privateJwk: device.privateJwk, privateKey: device.privateKey, publickey: device.publickey, data })).signature
        })
        return { ok: true, kind }
      } finally { try { client.close() } catch (_) {} }
    },

    /** ¿Puede ESTE dispositivo aprobar pedidos? Mismo criterio que `canAdminVault`. */
    async canApproveVault () {
      if (!loadVaultCert() && selfLink) return (adminLink()?.v.cert.scope || []).includes('vault:approve')
      if (certDesfasadoDelActa()) { try { await renovarCert() } catch (_) {} }
      const v = loadVaultCert()
      return !!v?.cert && (v.cert.scope || []).includes('vault:approve')
    },

    /**
     * ¿Puede ESTE dispositivo administrar el perfil a distancia? Sale del scope del
     * cert que le dio la bóveda, no de una preferencia: la interfaz pregunta para
     * saber qué pintar, pero quien decide es la bóveda al recibir la petición.
     */
    async canAdminVault () {
      // Si el acta ya dice que este aparato administra pero el cert todavía no, se ESPERA a
      // renovarlo aquí mismo. Disparar la renovación y contestar «no» dejaba la consola
      // escondida hasta la siguiente visita, y el dueño —que acababa de dar el permiso— no
      // tenía forma de saber que solo faltaba recargar.
      if (!loadVaultCert() && selfLink) return (adminLink()?.v.cert.scope || []).includes('vault:admin')
      if (certDesfasadoDelActa()) { try { await renovarCert() } catch (_) {} }
      const v = loadVaultCert()
      return !!v?.cert && (v.cert.scope || []).includes('vault:admin')
    },

    // Lista (solo lectura) de dispositivos enrolados en tu vault.
    /**
     * `to`: A UNA BÓVEDA CONCRETA de la cuenta (su llave de comunicación), la que la pantalla
     * administra. Sin él contesta la que emitió mi papel. Antes la lista iba siempre a esa,
     * aunque la consola administrara la otra: la cabecera era de la Nube y los aparatos, sus
     * papeles y sus versiones eran del PC (2026-10-27: «parece que mezcla cosas»).
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async listVaultDevices ({ to = null } = {}) {
      const v = loadVaultCert(); const device = loadVaultDevice()
      if (to && !(loadActa()?.members || []).some((m) => m.pub === to && m.vault)) {
        throw Object.assign(new Error('listVaultDevices: that key is not a vault of this account'), { code: 'not-a-vault' })
      }
      const target = to ? { to, timeoutMs: VAULT_WAKE_MS } : {}
      // ESTE NAVEGADOR ES LA BÓVEDA: la lista sale de ella, por el camino local, con lo mismo
      // que da el binario (qué versión corre cada aparato, dónde corre, si le llegan avisos).
      // El acta es la nuestra: no hay nada que adoptar.
      if ((!v?.cert || !device) && adminLink()?.self) {
        const self = /** @type {NonNullable<ReturnType<typeof adminLink>>} */ (adminLink())
        const res = await remoteDevices({ acta: loadActa(), master: self.v.master, proxy: self.v.proxy, device: self.device, cert: self.v.cert, sinceSeq: loadActa()?.seq ?? 0, ...target })
        return { ...res, acta: loadActa() }
      }
      if (!v?.cert || !device) {
        // SOLO SE AVISA SI ES RARO. Un aparato que manda en su propia cuenta —o que aún no
        // entró en ninguna bóveda— no está paired y no pasa absolutamente nada: avisar ahí
        // es ensuciar la consola de todo el mundo con el estado normal. Lo que sí es raro,
        // y hasta ahora era mudo, es guardar el acta de OTRO y no tener con qué llamarle.
        const acta = loadActa()
        if (acta && acta.sealer !== publickeyJwkStr) {
          console.warn('[identity] cannot reach the vault that seals this account:', JSON.stringify({
            cert: !!v?.cert, device: !!device, acta: acta.seq
          }))
        }
        throw new Error('this device is not paired with a vault')
      }
      maybeRenewVaultCert()
      try {
        const res = await remoteDevices({ acta: loadActa(), master: v.master, proxy: v.proxy, device, cert: v.cert, sinceSeq: loadActa()?.seq ?? 0, onRevoked: wipeVaultLink, ...target })
        // El acta viaja con la lista: así los cambios de política llegan sin canal aparte.
        // Si estuve apagado, viene la CADENA y se adopta eslabón a eslabón (§1.3).
        // Y si no encaja, SE DICE (2026-10-27): callado, el navegador de Seyacat se quedó en la #74
        // con la bóveda en la #77, y la única pista era que no salía la bóveda de la nube.
        try {
          const antes = loadActa()?.seq ?? null
          let r = res.chain?.length && res.chain[0].profileId === loadActa()?.profileId
            ? await adoptChain(res.chain)
            : res.acta ? await (res.acta.profileId === loadActa()?.profileId ? adoptActa(res.acta) : joinProfile(res.acta)) : null
          // Si la bóveda que contestó no guarda mi acta, la cadena corta no llega: se sube por la
          // de selladoras, que viaja siempre.
          if (r && !r.adopted && !r.joined && res.sealerChain?.length) {
            const s = await adoptSealerChain(res.sealerChain)
            if (s.adopted) r = s
            else r = { ...r, reason: `${r.reason}; ${s.reason}` }
          }
          const llega = res.acta?.seq ?? res.chain?.[res.chain.length - 1]?.seq ?? null
          if (r && !r.adopted && !r.joined && llega != null && antes != null && llega > antes) {
            console.warn(`[identity] the vault is on record #${llega} and this device stays on #${antes}: ${r.reason}`)
          }
        } catch (e) { console.warn('[identity] could not adopt the record from the vault: ' + /** @type {any} */ (e).message) }
        // El acta acaba de llegar: si trae permisos que el cert no lleva, se renueva YA. La
        // comprobación de arriba corrió ANTES de tenerla, así que sin esto haría falta una
        // segunda visita para estrenar un permiso recién concedido.
        maybeRenewVaultCert()
        // EL ACTA QUE SE DEVUELVE ES LA ADOPTADA, no la que llegó: la respuesta no trae
        // remitente comprobable, y quien llama decide con ella quién es de la cuenta (la
        // terminal, a qué máquina le abre una consola). Si la recibida no se pudo adoptar,
        // vale la que ya se tenía comprobada.
        return { ...res, acta: loadActa() }
      } catch (e) { return handleVaultError(e) }
    },

    // El cert de delegación de este dispositivo (para presentarlo al proxy en `identify`
    // → "una identidad": el proxy bindea tu pubkey también bajo tu maestra M). Sin secretos.
    /**
     * Lo que este dispositivo presenta al identificarse ante el proxy: su cert de
     * delegación y su ACTA de perfil. Con el cert, el proxy enruta lo dirigido a la
     * maestra; con el acta, lo dirigido a la PERSONA (cualquiera de sus dispositivos).
     * Sin secretos: las dos cosas son públicas y auto-verificables.
     */
    async getVaultCert () {
      const v = loadVaultCert()
      const acta = loadActa()
      if (!v?.cert) return acta ? { cert: null, master: null, acta } : null
      return { cert: v.cert, master: v.master, acta }
    },

    async listContacts () {
      return Object.values(await freshPeers()).filter(p => p && p.isContact).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0))
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async setMyNickname ({ nickname }) {
      return { me: applyMeUpdate({ nickname }) }
    },

    // Perfil completo (avatar 250x250, links de redes, datos), cada ítem con `visible`
    // (oculto = no se comparte). Merge: no pisa lo que no venga en el patch.
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async updateMe ({ patch } = {}) {
      return { me: applyMeUpdate(patch || {}) }
    },
    async getMe () { return me },
    /**
     * CÓMO FUE EL ÚLTIMO EMPUJÓN del perfil a la bóveda. Existe para que la interfaz pueda
     * decir «esto no se guardó» en vez de enseñar tan tranquila un perfil que solo vive en
     * este aparato — que es lo que pasaba cuando el fallo se tragaba.
     * `{ ok, at, error }`.
     */
    async profilePushState () { return lastProfilePush },
    // Subconjunto PÚBLICO del perfil (solo lo marcado visible) — para compartir/publicar.
    async publicMe () {
      const m = me || {}
      /** @type {Record<string, any>} */
      const out = { publickey: m.publickey, encryptionPubkey: m.encryptionPubkey }
      if (m.nickname) out.nickname = m.nickname
      if (m.avatar && m.avatarVisible !== false) out.avatar = m.avatar
      // Campos estándar: sensibles (telefono/direccion) solo si su flag === true; el resto salvo flag === false.
      for (const [k] of STD_FIELD_CAPS) {
        if (!m[k]) continue
        const shown = STD_FIELDS_SENSITIVE.has(k) ? (m[k + 'Visible'] === true) : (m[k + 'Visible'] !== false)
        if (shown) out[k] = m[k]
      }
      if (Array.isArray(m.links)) { const v = m.links.filter((/** @type {any} */ l) => l.visible !== false).map(({ visible, ...r }) => r); if (v.length) out.links = v }
      if (Array.isArray(m.fields)) { const v = m.fields.filter((/** @type {any} */ f) => f.visible !== false).map(({ visible, ...r }) => r); if (v.length) out.fields = v }
      return out
    },

    async getEncryptionPubkey () { return encPublickeyJwkStr },

    /**
     * Cifra para uno o varios destinatarios. Dos cosas que cambian respecto de antes:
     *
     * 1. **El sobre va atado a la LLAVE, no a la conexión.** Cada envoltura se indexa por un
     *    id derivado de la llave de cifrado del destinatario, en vez del token del proxy: así
     *    puede abrirla también un dispositivo que no estaba conectado cuando se envió.
     * 2. **Se cifra a TODOS los dispositivos de esa persona**, si conocemos su tarjeta de
     *    perfil (§tarjeta). Le escribes a la persona, no al aparato desde el que te habló.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async encrypt ({ recipients, plaintext }) {
      if (!Array.isArray(recipients) || recipients.length === 0) throw new Error('recipients required')
      if (typeof plaintext !== 'string') throw new Error('plaintext required')
      // Expandir cada destinatario a TODOS los dispositivos de su perfil que conozcamos.
      const encPubs = new Set()
      const peers = await freshPeers()
      for (const r of recipients) {
        if (!r) continue
        if (r.encryptionPubkey) encPubs.add(r.encryptionPubkey)
        const card = (r.publickey && peers[r.publickey]?.card) || null
        for (const kk of (card?.keys || [])) if (kk.encPub) encPubs.add(kk.encPub)
      }
      return encryptFor({ myEncPrivateKey: encKeypair.privateKey, encPubs, plaintext })
    },

    /**
     * Descifra. Busca MI envoltura por el id de mi llave de cifrado (v2); `myToken` ya no
     * hace falta y se acepta solo por compatibilidad de llamada.
     * @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía
     */
    async decrypt ({ senderEncryptionPubkey, myToken, envelope }) {
      const plaintext = await decryptFrom({
        myEncPrivateKey: encKeypair.privateKey, myEncPub: encPublickeyJwkStr,
        senderEncPub: senderEncryptionPubkey, envelope, myToken
      })
      return { plaintext }
    },

    async exportIdentity () {
      const raw = kv.getItem(KEY_STORAGE)
      if (!raw) {
        throw new Error('This profile stores its key as NON-exportable (theft protection). ' +
          'To use this identity in another browser, link that browser to your vault from profile.dotrino.com.')
      }
      const keys = JSON.parse(raw)
      const encRaw = kv.getItem(ENC_KEY_STORAGE)
      const encKeys = encRaw ? JSON.parse(encRaw) : null
      return {
        version: 2,
        privateJwk: keys.privateJwk,
        publicJwk: keys.publicJwk,
        encPrivateJwk: encKeys?.privateJwk || null,
        encPublicJwk: encKeys?.publicJwk || null,
        me: loadMe(),
        peers: await freshPeers(),
        exportedAt: new Date().toISOString()
      }
    },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async syncConnect ({ clientId }) { if (!sync) throw new Error('sync not ready'); return sync.connectGoogle(clientId) },
    async syncDisconnect () { if (!sync) return; return sync.disconnectGoogle() },
    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async syncUnlock ({ passphrase }) { if (!sync) throw new Error('sync not ready'); return sync.unlock(passphrase) },
    async syncLock () { if (!sync) return; return sync.lock() },
    async syncStatus () { return sync ? sync.getStatus() : { connected: false, unlocked: false, dirty: false } },
    async syncNow () { if (!sync) throw new Error('sync not ready'); await sync.pull(); await sync.push(); return sync.getStatus() },

    /** @param {HandlerParams} params  lo que llega por `postMessage` o la API: sin comprobar todavía */
    async importIdentity ({ privateJwk, publicJwk, encPrivateJwk, encPublicJwk, me: meIn, peers: peersIn }) {
      if (!privateJwk || !publicJwk) throw new Error('privateJwk and publicJwk required')
      await crypto.subtle.importKey('jwk', publicJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify'])
      await adoptJwkPair('sign', KEY_STORAGE, privateJwk, publicJwk)
      if (encPrivateJwk && encPublicJwk) {
        await adoptJwkPair('enc', ENC_KEY_STORAGE, encPrivateJwk, encPublicJwk)
      } else {
        kv.removeItem(ENC_KEY_STORAGE)
      }
      if (peersIn && typeof peersIn === 'object' && Object.keys(peersIn).length) {
        savePeers({ ...await freshPeers(), ...takeNotesOutOfBook(peersIn) })
      }
      keypair = await loadOrCreateKeypair()
      publickeyJwkStr = JSON.stringify(keypair.publicJwk)
      encKeypair = await loadOrCreateEncKeypair()
      encPublickeyJwkStr = JSON.stringify(encKeypair.publicJwk)
      const newMe = meIn && meIn.publickey === publickeyJwkStr
        ? { ...meIn, encryptionPubkey: encPublickeyJwkStr }
        : { publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr, ...(meIn?.nickname ? { nickname: meIn.nickname } : {}) }
      saveMe(newMe)
      signPendingRatings()
      return { me: newMe }
    }
  }

  // ----- bootstrap -----

  // Cuentas que NACIERON para un emparejamiento que nunca llegó a término y se quedaron ahí:
  // se cerró la pestaña con el código en pantalla, o se recargó a mitad. No tienen bóveda y
  // no pueden llegar a tenerla —el intento vivía en la llamada que se cortó—, así que son
  // cuentas fantasma: vacías, sin dueño y ensuciando el conmutador. Aquí se recogen, y si la
  // activa era una de ellas se vuelve a la que estabas usando antes (`from`).
  //
  // Nunca se borra la última: quedarse sin ninguna es peor que quedarse con una vacía. Y solo
  // se van las marcadas `pendingJoin` SIN certificado: en cuanto una se une a la bóveda la
  // marca se consume, así que ninguna cuenta de verdad entra en este barrido.
  {
    const list = loadProfiles()
    /** @param {ProfileEntry} p */
    const orphan = (p) => p.pendingJoin && !vaultCertOf(p.id)
    const dead = list.filter(orphan)
    const alive = list.filter((p) => !orphan(p))
    if (dead.length && alive.length) {
      const stored = rawKv.getItem(CURRENT_STORAGE)
      const back = dead.find((p) => p.id === stored)?.from
      for (const p of dead) {
        try { await purgeProfile(p.id) } catch (e) { console.warn('[identity] could not discard a ghost account:', /** @type {any} */ (e)?.message || e) }
      }
      if (back && alive.some((p) => p.id === back)) rawKv.setItem(CURRENT_STORAGE, back)
    }
  }

  // Perfil activo (multi-perfil por dispositivo). Si no hay perfiles, se crea el primero; si
  // existe una identidad ÚNICA vieja (pre-multi-perfil, claves sin namespace), se ADOPTA como
  // "Perfil 1" — sin pérdida. A partir de acá `kv` está scopeado a `currentPid`.
  {
    let profiles = loadProfiles()
    currentPid = rawKv.getItem(CURRENT_STORAGE)
    if (!profiles.length) {
      const pid = 'p' + crypto.randomUUID().slice(0, 8)
      // Migración: adoptar la identidad única vieja (si la hay) copiando sus claves al namespace de pid.
      const legacy = rawKv.getItem(KEY_STORAGE)
      if (legacy) {
        for (const s of ['keypair', 'enc-keypair', 'me', 'nonces', 'delegations', 'revocations', 'vault.device', 'vault.cert']) {
          const v = rawKv.getItem('dotrino.identity.' + s)
          if (v != null) rawKv.setItem(`dotrino.identity.p.${pid}.${s}`, v)
        }
        try { await peers.adoptLegacy?.(pid) } catch (_) { /* peers viejos opcionales */ }
      }
      currentPid = pid
      profiles = [{ id: pid, name: '', pubkey: null }]
      saveProfiles(profiles)
      rawKv.setItem(CURRENT_STORAGE, pid)
    } else if (!currentPid || !profiles.find((p) => p.id === currentPid)) {
      currentPid = profiles[0].id
      rawKv.setItem(CURRENT_STORAGE, currentPid)
    }
  }
  // ----- CUENTAS DE PASO: barrer las abandonadas y recuperar la de ESTA pestaña -----
  //
  // Va después de elegir el perfil activo y antes de abrir ninguna llave: si esta pestaña
  // reclama una, es ESA la que se abre, y las que nadie mantiene vivas se van antes de que
  // nada las pueda usar.
  {
    const vivas = loadVolatile()
    const reclamada = (() => { try { return sessionKv?.getItem(VOLATILE_CLAIM) || null } catch (_) { return null } })()
    const ahora = Date.now()
    let cambio = false
    for (const [pid, visto] of Object.entries(vivas)) {
      if (pid === reclamada || (ahora - visto) < VOLATILE_STALE_MS) continue
      try { await purgeProfile(pid) }
      catch (e) { console.warn('[identity] could not sweep an abandoned walk-in account:', /** @type {any} */ (e)?.message || e) }
      delete vivas[pid]; cambio = true
    }
    if (cambio) saveVolatile(vivas)

    const sigueAhi = reclamada && vivas[reclamada] && rawKv.getItem(`dotrino.identity.p.${reclamada}.login`)
    if (sigueAhi) {
      volatilePids.add(reclamada)
      let suyo = null
      try { suyo = JSON.parse(rawKv.getItem(`dotrino.identity.p.${reclamada}.me`) || 'null') } catch (_) {}
      volatileProfiles = [{ id: reclamada, name: suyo?.nickname || '', pubkey: suyo?.publickey || null }]
      currentPid = reclamada
      keepBeating(reclamada)
    } else if (reclamada) {
      try { sessionKv?.removeItem(VOLATILE_CLAIM) } catch (_) {}
    }
  }

  await peers.setProfile?.(currentPid, { volatile: volatilePids.has(currentPid) })

  keypair = await loadOrCreateKeypair()
  publickeyJwkStr = JSON.stringify(keypair.publicJwk)
  encKeypair = await loadOrCreateEncKeypair()
  encPublickeyJwkStr = JSON.stringify(encKeypair.publicJwk)

  // Purga del JWK legado SIN namespace (pre-multi-perfil): la migración a
  // perfiles lo COPIABA sin borrarlo. Con keyStore (llaves no extractables) no
  // puede quedar ninguna privada en claro: si la llave activa ya vive en el
  // keyStore y coincide con la legada, se elimina el plano.
  if (keyStore) {
    try {
      const legacy = JSON.parse(rawKv.getItem(KEY_STORAGE) || 'null')
      if (legacy && JSON.stringify(legacy.publicJwk) === publickeyJwkStr) {
        rawKv.removeItem(KEY_STORAGE)
        rawKv.removeItem(ENC_KEY_STORAGE)
      }
    } catch (_) {}
  }

  await initPeerStorage()
  cleanPeerBook()

  const persistedMe = loadMe()
  if (persistedMe && persistedMe.publickey === publickeyJwkStr) {
    me = persistedMe
    if (me.encryptionPubkey !== encPublickeyJwkStr) {
      me = { ...me, encryptionPubkey: encPublickeyJwkStr }
      kv.setItem(ME_STORAGE, JSON.stringify(me))
    }
  } else {
    me = { publickey: publickeyJwkStr, encryptionPubkey: encPublickeyJwkStr }
    kv.setItem(ME_STORAGE, JSON.stringify(me))
  }
  // Acta de perfil: si no existe, nace ahora (un miembro, este dispositivo, que es el master).
  try { await ensureActa() } catch (e) { console.warn('[identity] could not create the profile record:', /** @type {any} */ (e).message) }

  // Perfil compartido: jalar del vault en background (gana el más nuevo).
  pullProfileFromVault()
  // Y, si a este aparato no le queda papel con el que llamar, preguntar si sigue siendo de
  // la casa. Es lo único que le queda por hacer, y hasta ahora no lo hacía nadie.
  askIfStillAMember()

  // Registrar el pubkey (y nombre) del perfil activo en su meta → para avatar/listado sin abrir cada perfil.
  {
    const list = loadProfiles(); const e = list.find((p) => p.id === currentPid)
    if (e && (e.pubkey !== publickeyJwkStr || (!e.name && me?.nickname))) {
      e.pubkey = publickeyJwkStr; if (!e.name && me?.nickname) e.name = me.nickname; saveProfiles(list)
    }
  }

  if (typeof makeSync === 'function') {
    sync = makeSync({
      fileName: 'dotrino-identity-backup.json',
      kind: 'identity',
      exportLocal: exportLocalForSync,
      applyMerged: applyMergedFromSync,
      mergeFn: mergeForSync
    })
  }
  // Un cambio en el libro de contactos avisa a los dos respaldos: Drive (si está) y la bóveda.
  onDirty(() => { if (sync) sync.markDirty(); schedulePeerSync(1500) })

  // ----- el libro de contactos en la bóveda (peerSync.js) -----
  //
  // Solo con bóveda y con la clave de contenido; una cuenta volátil no guarda contactos en ningún
  // sitio, tampoco en la bóveda. Sin bóveda no es un error: es el estado normal, y no se dice.
  /** @type {ReturnType<typeof setTimeout> | undefined} */
  let peerSyncTimer
  let peerSyncRunning = false
  /** @param {number} delay */
  function schedulePeerSync (delay) {
    if (volatilePids.has(currentPid)) return
    clearTimeout(peerSyncTimer)
    peerSyncTimer = setTimeout(runPeerSync, delay)
    peerSyncTimer?.unref?.()
  }
  async function runPeerSync () {
    if (peerSyncRunning) { schedulePeerSync(3000); return }
    if (!loadVaultCert()?.cert || volatilePids.has(currentPid)) return
    peerSyncRunning = true
    try {
      const { incoming } = await syncPeers({ peers: await freshPeers(), call: (method, args) => handlers.vaultStore({ method, args }) })
      if (incoming.length) {
        const here = { ...await freshPeers() }
        const { merged, changed } = await mergePeerMaps(here, Object.fromEntries(incoming.map((r) => [r.publickey, r])))
        // Fundido en su sitio, sin volver a marcar sucio (sería subirlo otra vez para nada).
        if (changed) { setPeersDirect(merged, here); signPendingRatings() }
      }
    } catch (e) {
      const err = /** @type {any} */ (e)
      if (!['not-paired', 'no-content-key'].includes(err?.code)) console.warn(`[cc-identity] contact book ↔ vault failed (${err?.code || 'error'}): ${err?.message}`)
    } finally { peerSyncRunning = false }
  }
  schedulePeerSync(4000)
  setInterval(() => schedulePeerSync(0), 5 * 60_000)?.unref?.()

  // ----- gate del candado: TODO handler no exento exige perfil desbloqueado -----
  refreshLockState()
  signPendingRatings()
  for (const name of Object.keys(handlers)) {
    if (LOCK_EXEMPT.has(name)) continue
    const h = /** @type {Record<string, (params: any) => any>} */ (handlers)
    const fn = h[name]
    h[name] = async (params) => {
      if (locked) refreshLockState() // otra pestaña pudo desbloquear… no: session es por pestaña; re-chequea por si se quitó el pwd
      if (locked) throw new Error('profile locked: unlock it with your password (unlockProfile)')
      return fn(params)
    }
  }

  return {
    handlers,
    get me () { return me },
    /** ¿Está la maestra bajo llave? Cerrada, esta identidad NO puede firmar nada. */
    get masterLocked () { return !keypair?.privateKey },
    /** Echa el candado a la maestra que ya existía (al abrir el perfil). Idempotente. */
    sealMasterKey,
    /** Quita del acta, en una sola, los aparatos cuyo papel ya no tiene vuelta atrás. */
    pruneExpiredDevices,
    /** Al abrir: nombra mi llave de cifrado y envuelve la clave de contenido a quien le falte. */
    completeKeyring,
    /** Recarga el par tras abrir el candado, sin reabrir la identidad entera. */
    async reloadMasterKey () {
      keypair = await loadOrCreateKeypair()
      publickeyJwkStr = JSON.stringify(keypair.publicJwk)
      if (keypair?.privateKey) { await unsealEncKeypair(); signPendingRatings() }
      return { locked: !keypair?.privateKey }
    },
    sync,
    /**
     * Adoptar un aparato que acaba de entrar con usuario y contraseña. Lo normal es llamar
     * al handler `loginWithPassword`, que primero HABLA con la bóveda; esto es solo la
     * segunda mitad —instalar lo que salió de ahí—, y vive en el objeto del núcleo (no en
     * `handlers`) porque ninguna aplicación tiene por qué poder instalar una identidad.
     */
    adoptLogin,
    /**
     * La bóveda que corre aquí mismo se presenta (`startBrowserVault`): `{ cert, proxy, open }`
     * —`open` es su canal local, ver `registerLocalVault` en `remote.js`—, o `null` al
     * pararse (ver `adminLink`). En el núcleo y no en `handlers`: ninguna
     * aplicación tiene por qué poder decir dónde está la bóveda de esta cuenta.
     */
    /** @param {{ cert: any, proxy: string, open: (onReply: (reply: any) => void) => { send (payload: any): void, close (): void } } | null} [self] */
    setSelfVault (self = null) {
      if (self && (!self.cert || typeof self.proxy !== 'string' || typeof self.open !== 'function')) throw new Error('setSelfVault: cert, proxy and open are required')
      try { selfLinkOff?.() } catch (_) {}
      selfLinkOff = null
      selfLink = self ? { cert: self.cert, proxy: self.proxy } : null
      if (self && publickeyJwkStr) selfLinkOff = registerLocalVault(publickeyJwkStr, self.open)
    },
    /** @param {(status: any) => void} fn */
    onSyncStatus (fn) { if (sync) sync.onStatus(fn) },
    /** @param {(payload: any) => void} fn */
    onVaultEvent (fn) { vaultListeners.add(fn); return () => vaultListeners.delete(fn) }
  }
}
