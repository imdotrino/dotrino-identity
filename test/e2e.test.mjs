/**
 * EL SOBRE DE PERSONA A PERSONA, FUERA DEL NÚCLEO (`@dotrino/identity/e2e`).
 *
 * Un agente headless con su propia llave de cifrado tiene que armar y abrir el MISMO sobre que
 * una app del navegador: si no, lo que le manda al messenger llega como «no es para mí». Aquí
 * se cruzan los dos caminos contra un núcleo normal, en las dos direcciones, y se comprueba lo
 * que hace que el sobre pruebe quién lo mandó: abierto con otra llave de remitente, no abre.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { createIdentityCore } from '../vault/core.js'
import { keyIdentity, encryptFor, decryptFrom } from '../vault/e2e.js'

function kvMemoria () {
  const m = new Map()
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), keys: () => [...m.keys()] }
}
function peersMemoria () {
  let p = {}
  return {
    initPeerStorage: async () => {}, loadPeers: () => p, savePeers: (x) => { p = x },
    setPeersDirect: (x) => { p = x }, upsertPeer: (pk, patch) => { p[pk] = { ...(p[pk] || {}), publickey: pk, ...patch }; return p[pk] },
    onDirty: () => {}
  }
}

async function encKeys () {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey)
  return { privateKey: pair.privateKey, encPub: JSON.stringify({ kty, crv, x, y }) }
}

async function nucleo () {
  const core = await createIdentityCore({ kv: kvMemoria(), peers: peersMemoria() })
  return core.handlers
}

test('lo que sella un agente lo abre el núcleo del navegador, y al revés', async () => {
  const h = await nucleo()
  const browserEncPub = await h.getEncryptionPubkey()
  const agent = keyIdentity(await encKeys())

  const toBrowser = await agent.encrypt([{ encryptionPubkey: browserEncPub }], 'hola desde la PC')
  assert.equal(Object.keys(toBrowser.wrap).length, 1)
  const opened = await h.decrypt({ senderEncryptionPubkey: agent.encryptionPubkey(), envelope: toBrowser })
  assert.equal(opened.plaintext, 'hola desde la PC')

  const toAgent = await h.encrypt({ recipients: [{ encryptionPubkey: agent.encryptionPubkey() }], plaintext: 'recibido' })
  assert.equal(await agent.decrypt(browserEncPub, toAgent), 'recibido')
})

test('con otra llave de remitente no abre: el sobre prueba quién lo selló', async () => {
  const h = await nucleo()
  const browserEncPub = await h.getEncryptionPubkey()
  const agent = await encKeys()
  const impostor = await encKeys()
  const env = await encryptFor({ myEncPrivateKey: agent.privateKey, encPubs: [browserEncPub], plaintext: 'secreto' })
  await assert.rejects(h.decrypt({ senderEncryptionPubkey: impostor.encPub, envelope: env }))
})

test('quien no está entre los destinatarios no lo abre', async () => {
  const a = await encKeys()
  const b = await encKeys()
  const c = await encKeys()
  const env = await encryptFor({ myEncPrivateKey: a.privateKey, encPubs: [b.encPub], plaintext: 'x' })
  await assert.rejects(
    decryptFrom({ myEncPrivateKey: c.privateKey, myEncPub: c.encPub, senderEncPub: a.encPub, envelope: env }),
    /not among the message recipients/
  )
})

test('una llave que no se puede importar se omite y el sobre queda sin ella', async () => {
  const a = await encKeys()
  const b = await encKeys()
  const env = await encryptFor({ myEncPrivateKey: a.privateKey, encPubs: [b.encPub, 'no-es-una-llave'], plaintext: 'x' })
  assert.equal(Object.keys(env.wrap).length, 1)
})

test('sin NINGÚN destinatario sellable no sale un sobre vacío: se para con la causa', async () => {
  const a = await encKeys()
  await assert.rejects(
    () => encryptFor({ myEncPrivateKey: a.privateKey, encPubs: ['no-es-una-llave'], plaintext: 'x' }),
    (e) => e.code === 'no-recipients' && /no recipient could be sealed/.test(e.message))
})

test('e2e.js no usa import() dinámico: un service worker no lo admite (0.140.0 sellaba sobres vacíos en la extensión)', async () => {
  const { readFile } = await import('node:fs/promises')
  const src = await readFile(new URL('../vault/e2e.js', import.meta.url), 'utf8')
  const code = src.split('\n').filter((l) => !/^\s*(\*|\/\/|\/\*)/.test(l)).join('\n')
  assert.doesNotMatch(code, /\bimport\s*\(/)
})
