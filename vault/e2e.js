/**
 * e2e.js — EL SOBRE DE PERSONA A PERSONA (v2), como funciones puras.
 *
 * Es el sobre que arma `identity.encrypt` y abre `identity.decrypt`: una clave AES nueva por
 * mensaje, envuelta para cada destinatario con ECDH entre la llave de cifrado de QUIEN MANDA y
 * la del destinatario. Por eso prueba de quién viene: solo lo pudo armar quien tiene la privada
 * de esa llave (el puente `identitySealing` de `@dotrino/proxy-client` la entrega como
 * `senderEncPub`).
 *
 * Vivía solo dentro del núcleo, atado a SU par de llaves. Sale aquí para que un aparato
 * headless que tiene su propia llave de cifrado (un agente de `@dotrino/remote-agent`) arme y
 * abra el MISMO sobre que una app del navegador, sin una segunda copia de la cripto. El núcleo
 * usa estas mismas funciones.
 *
 * No hay cripto nueva: ECDH P-256 + AES-GCM, como siempre.
 */

import { pubkeyId } from './keyid.js'

/** @param {ArrayBuffer | ArrayLike<number>} buf @returns {string} */
export function bufToBase64 (buf) {
  const bytes = new Uint8Array(buf)
  let s = ''
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i])
  return btoa(s)
}

/** @param {string} b64 @returns {ArrayBuffer} */
export function base64ToBuf (b64) {
  const s = atob(b64)
  const bytes = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i)
  return bytes.buffer
}

/** @param {string | JsonWebKey} jwkStr @returns {Promise<CryptoKey>} */
export async function importPeerEncPubkey (jwkStr) {
  const jwk = typeof jwkStr === 'string' ? JSON.parse(jwkStr) : jwkStr
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, [])
}

/**
 * La clave AES compartida entre mi privada y la pública del otro.
 * @param {any} myPriv  CryptoKey ECDH, o el asa de una llave del chip (`external`)
 * @param {CryptoKey} peerPub
 * @returns {Promise<CryptoKey>}
 */
export async function deriveSharedAesKey (myPriv, peerPub) {
  if (myPriv?.external) {
    // Llave EXTERNA: el chip da los 32 bytes del secreto ECDH, que es exactamente lo que
    // `deriveKey` ECDH→AES-256 usa por dentro. Mismo AES, sin que la privada salga.
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', peerPub)
    const bits = await myPriv.deriveBits(JSON.stringify({ kty, crv, x, y }))
    return crypto.subtle.importKey('raw', bits, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  }
  if (!myPriv?.usages?.includes('deriveKey')) {
    // Una llave que solo admite `deriveBits` (la de un agente, `makeEncKeypair`): los mismos
    // 32 bytes del secreto ECDH, y el mismo AES que daría `deriveKey`.
    const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, myPriv, 256)
    return crypto.subtle.importKey('raw', bits, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  }
  return crypto.subtle.deriveKey(
    { name: 'ECDH', public: peerPub },
    myPriv,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

/**
 * Id estable y corto de una llave de cifrado: con esto se indexan las envolturas. Es el
 * `pubkeyId` de `keyid.js` (SHA-256 del JWK canónico) cortado a 16.
 *
 * IMPORT ESTÁTICO, y no es estética: un service worker (la extensión de contraseñas) no
 * admite `import()` dinámico. Con `await import('./capabilities.js')` aquí, cada envoltura
 * fallaba dentro del `catch` de `encryptFor` y el sobre salía SIN destinatarios: la bóveda
 * lo recibía, «no es para mí», y la extensión veía silencio (0.140.0, arreglado en 0.140.1).
 * @param {string} encPub
 * @returns {Promise<string>}
 */
export async function encKeyId (encPub) {
  return (await pubkeyId(encPub)).slice(0, 16)
}

/**
 * @typedef {{ v: 2, iv: string, ct: string, wrap: Record<string, { iv: string, ct: string }> }} E2eEnvelope
 */

/**
 * Cifra `plaintext` para cada llave de `encPubs`, con MI privada de cifrado.
 *
 * Un destinatario cuya llave no se puede importar se OMITE y no aparece en `wrap`: quien llama
 * mira si quedó alguien (`identitySealing` lo hace), porque un sobre sin envolturas está cifrado
 * de verdad y no lo abre nadie.
 *
 * @param {{ myEncPrivateKey: any, encPubs: Iterable<string>, plaintext: string }} args
 * @returns {Promise<E2eEnvelope>}
 */
export async function encryptFor ({ myEncPrivateKey, encPubs, plaintext }) {
  if (!myEncPrivateKey) throw new Error('encryptFor: myEncPrivateKey required')
  if (typeof plaintext !== 'string') throw new Error('plaintext required')
  const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt'])
  const kRaw = await crypto.subtle.exportKey('raw', k)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(plaintext))
  /** @type {Record<string, { iv: string, ct: string }>} */
  const wrap = {}
  /** @type {any} */
  let lastError = null
  for (const encPub of new Set(encPubs)) {
    try {
      const peerPub = await importPeerEncPubkey(encPub)
      const sharedKey = await deriveSharedAesKey(myEncPrivateKey, peerPub)
      const wrapIv = crypto.getRandomValues(new Uint8Array(12))
      const wrappedCt = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: wrapIv }, sharedKey, kRaw)
      wrap[await encKeyId(encPub)] = { iv: bufToBase64(wrapIv), ct: bufToBase64(new Uint8Array(wrappedCt)) }
    } catch (e) { lastError = e /* destinatario omitido; si no queda NINGUNO, se para abajo */ }
  }
  // UN SOBRE SIN ENVOLTURAS NO LO ABRE NADIE, y salir así es fallar en silencio: el otro lado
  // lo descarta («no es para mí») y quien pidió solo ve que nadie contesta. Se para aquí, con
  // la causa.
  if (Object.keys(wrap).length === 0) {
    throw Object.assign(new Error('encryptFor: no recipient could be sealed' + (lastError ? ` (${lastError.message})` : '')), { code: 'no-recipients' })
  }
  return { v: 2, iv: bufToBase64(iv), ct: bufToBase64(new Uint8Array(ct)), wrap }
}

/**
 * Abre un sobre que me mandó `senderEncPub`. Busca MI envoltura por el id de mi llave (v2);
 * `myToken` solo por los sobres v1, que se indexaban por la conexión.
 *
 * Lanza si no soy destinatario o si no lo selló esa llave (AES-GCM no autentica con otra).
 *
 * @param {{ myEncPrivateKey: any, myEncPub: string, senderEncPub: string, envelope: any, myToken?: string | null }} args
 * @returns {Promise<string>}
 */
export async function decryptFrom ({ myEncPrivateKey, myEncPub, senderEncPub, envelope, myToken = null }) {
  if (!senderEncPub) throw new Error('senderEncryptionPubkey required')
  if (!envelope || (envelope.v !== 1 && envelope.v !== 2)) throw new Error('Unsupported envelope')
  const myId = await encKeyId(myEncPub)
  const myEntry = envelope.wrap && (envelope.wrap[myId] || (myToken ? envelope.wrap[myToken] : null))
  if (!myEntry) throw new Error('this device is not among the message recipients')
  const senderPub = await importPeerEncPubkey(senderEncPub)
  const sharedKey = await deriveSharedAesKey(myEncPrivateKey, senderPub)
  const kRaw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(base64ToBuf(myEntry.iv)) }, sharedKey, base64ToBuf(myEntry.ct))
  const k = await crypto.subtle.importKey('raw', kRaw, { name: 'AES-GCM', length: 256 }, false, ['decrypt'])
  const ptBytes = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(base64ToBuf(envelope.iv)) }, k, base64ToBuf(envelope.ct))
  return new TextDecoder().decode(ptBytes)
}

/**
 * UNA IDENTIDAD DE CIFRADO desde un par de llaves suelto, con el dialecto del núcleo
 * (`encryptionPubkey()`, `encrypt(destinatarios, texto)`, `decrypt(remitente, sobre)` →
 * cadena). Es lo que `identitySealing` de `@dotrino/proxy-client` acepta, así que un aparato
 * headless sella con el mismo sobre que una app del navegador:
 *
 *   identitySealing(keyIdentity({ encPub, privateKey }), { app: 'messenger' })
 *
 * No expande destinatarios por su tarjeta de perfil (no tiene libreta): cifra a las llaves que
 * se le dan.
 *
 * @param {{ encPub: string, privateKey: any }} keys
 */
export function keyIdentity ({ encPub, privateKey }) {
  if (typeof encPub !== 'string' || !encPub) throw new Error('keyIdentity: encPub required')
  if (!privateKey) throw new Error('keyIdentity: privateKey required')
  return {
    encryptionPubkey: () => encPub,
    /** @param {Array<{ encryptionPubkey?: string }>} recipients @param {string} plaintext */
    encrypt: (recipients, plaintext) => encryptFor({
      myEncPrivateKey: privateKey,
      encPubs: (recipients || []).flatMap((r) => (typeof r?.encryptionPubkey === 'string' && r.encryptionPubkey ? [r.encryptionPubkey] : [])),
      plaintext
    }),
    /** @param {string} senderEncPub @param {any} envelope */
    decrypt: (senderEncPub, envelope) => decryptFrom({ myEncPrivateKey: privateKey, myEncPub: encPub, senderEncPub, envelope })
  }
}
