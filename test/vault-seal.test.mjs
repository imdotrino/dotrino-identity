/**
 * LO QUE UN APARATO LE PIDE A SU BÓVEDA VA SELLADO (`vault/vaultSeal.js`).
 *
 * Con un cliente de mentira que apunta lo que sale: se comprueba que el payload ENTERO va
 * dentro de un sobre (lo que vería el proxio no lleva el tipo, el `machine` ni el cajón), un
 * sobre por bóveda del acta, enrutado a la cuenta; y que sin a quién sellar no sale nada.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { sendToVault, acceptReply, vaultKeysOf, latestActa } from '../vault/vaultSeal.js'
import { wrapForMember, openWrap } from '../vault/content.js'

async function encKeypair () {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const j = await crypto.subtle.exportKey('jwk', kp.publicKey)
  return { privateKey: kp.privateKey, encPub: JSON.stringify({ kty: j.kty, crv: j.crv, x: j.x, y: j.y }) }
}

/** Un cliente con la forma del del proxio: sella como el pilar (`wrapForMember`) y apunta el cable. */
function fakeClient (encPubs, { actas = [] } = {}) {
  const wire = []
  return {
    wire,
    async encPubOf (pub) { if (!encPubs[pub]) throw Object.assign(new Error('no'), { code: 'no-encpub' }); return encPubs[pub] },
    async sendSealed (to, payload, { peerEncPub, ...opts }) {
      wire.push({ to, opts, message: { v: 1, sealed: await wrapForMember({ cek: JSON.stringify(payload), memberEncPub: peerEncPub }) } })
    },
    sendByPubkey (to, payload, opts) { wire.push({ to, opts, message: payload }) },
    async getActas () { return actas }
  }
}

const acta = (members, seq = 3) => ({ profileId: 'P', seq, members })
const payload = { type: 'vault.secrets', data: { op: 'secrets', ns: 'mi-cajon', machine: 'Portatil-XYZ', rek: 'R' }, signature: 's', cert: {} }

test('la petición entera va sellada, un sobre por bóveda, cada uno a la llave de SU bóveda', async () => {
  const a = await encKeypair(); const b = await encKeypair()
  const c = fakeClient({ A: a.encPub, B: b.encPub })
  const r = await sendToVault(c, { dest: 'MASTER', acta: acta([{ pub: 'A', cn: 'vault' }, { pub: 'B', cn: 'vault' }, { pub: 'PHONE', caps: ['sign'] }]), payload, quiet: true })
  assert.equal(r.sealed, 2)
  assert.equal(c.wire.length, 2)
  const cable = JSON.stringify(c.wire)
  for (const plain of ['vault.secrets', 'mi-cajon', 'Portatil-XYZ', '"rek"']) assert.ok(!cable.includes(plain), `nada en claro: ${plain}`)
  // A la llave de cada bóveda, no a `dest`: la maestra de una hermana no la escucha nadie en el proxio.
  assert.deepEqual(c.wire.map((w) => w.to[0]), ['A', 'B'])
  assert.ok(c.wire.every((w) => w.opts.quiet === true))
  // A la app de la bóveda: sin `app` el proxio se lo daba (y timbraba) a todas las apps de esa llave.
  assert.ok(c.wire.every((w) => w.opts.app === 'vault'))
  assert.deepEqual(JSON.parse(await openWrap({ wrap: c.wire[0].message.sealed, myEncPrivateKey: a.privateKey })), payload)
  assert.deepEqual(JSON.parse(await openWrap({ wrap: c.wire[1].message.sealed, myEncPrivateKey: b.privateKey })), payload)
})

test('con `to`, solo a esa bóveda', async () => {
  const a = await encKeypair()
  const c = fakeClient({ A: a.encPub })
  await sendToVault(c, { dest: 'A', to: 'A', acta: null, payload })
  assert.equal(c.wire.length, 1)
  assert.equal(c.wire[0].to[0], 'A')
})

/** Con el reloj donde diga: hasta el 2026-12-15 el claro se toleraba según la fecha. */
async function atClock (ms, fn) {
  const now = Date.now
  Date.now = () => ms
  try { return await fn() } finally { Date.now = now }
}
const NOVEMBER = Date.UTC(2026, 10, 10)

test('sin a quién sellar no sale nada, tampoco con el reloj atrasado a noviembre', async () => {
  await atClock(NOVEMBER, async () => {
    const c = fakeClient({})
    // Ni un acta sin bóveda, ni una bóveda que no anuncia su llave.
    await assert.rejects(() => sendToVault(c, { dest: 'M', acta: acta([]), payload }), { code: 'vault-unsealable' })
    await assert.rejects(() => sendToVault(c, { dest: 'M', acta: acta([{ pub: 'A', cn: 'vault' }]), payload }), { code: 'vault-unsealable' })
    assert.deepEqual(c.wire, [], 'por el cable no salió nada')
  })
})

test('el socket local no sella: no toca la red', async () => {
  const sent = []
  await sendToVault({ local: true, sendByPubkey: (to, p) => sent.push(p) }, { dest: 'M', acta: null, payload })
  assert.deepEqual(sent, [payload])
})

test('la respuesta: sellada sí; en claro nunca, tampoco con el reloj atrasado a noviembre', async () => {
  await atClock(NOVEMBER, () => {
    assert.equal(acceptReply({ meta: { sealed: true } }), true)
    assert.equal(acceptReply({ meta: { local: true }, local: true }), true)
    assert.equal(acceptReply({ meta: { sealed: false } }), false)
    assert.equal(acceptReply({ meta: null }), false)
  })
})

test('vaultKeysOf: solo las llaves de comunicación de bóveda', () => {
  assert.deepEqual(vaultKeysOf(acta([{ pub: 'A', cn: 'vault' }, { pub: 'S', cn: 'proxy' }, { pub: 'A', cn: 'vault' }])), ['A'])
  assert.deepEqual(vaultKeysOf(null), [])
})

test('latestActa no se fía del proxio: un acta que no verifica no se adopta', async () => {
  const mine = acta([{ pub: 'A', cn: 'vault' }], 3)
  const c = fakeClient({}, { actas: [acta([{ pub: 'EVIL', cn: 'vault' }], 9)] })
  assert.equal(await latestActa(c, mine), mine)
  const sinCache = { getActas: async () => { throw Object.assign(new Error('old proxy'), { code: 'no-acta-cache' }) } }
  assert.equal(await latestActa(sinCache, mine), mine)
  await assert.rejects(() => latestActa({ getActas: async () => { throw new Error('boom') } }, mine), /boom/)
})
