/**
 * UN PEDIDO QUE NO SALE FALLA UNA VEZ Y YA (0.147.1).
 *
 * En la 0.147.0, si no había a quién sellarle, el pedido fallaba bien pero la espera de la respuesta
 * quedaba armada: a los 15 s se rechazaba sin nadie que la atendiera, y eso tumba un proceso Node.
 * Y el saludo a la bóveda (`greetVault`) se mandaba una sola vez.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { register } from 'node:module'

register('./helpers/importmap-hooks.mjs', import.meta.url)

const { WebSocketProxyClient, openInvite } = await import('@dotrino/proxy-client')
const { requestDevices, enrollDevice, checkMembership } = await import('../vault/remote.js')
const { greetVault } = await import('../vault/vaultSeal.js')
const { makeDeviceKey, signWithDevice } = await import('../vault/capabilities.js')
const { makeEncKeypair } = await import('@dotrino/proxy-client')

/** Los rechazos sin dueño que hubo mientras corre `fn` (y un rato después). */
async function looseRejections (fn, afterMs = 0) {
  const loose = []
  const note = (e) => loose.push(e)
  process.on('unhandledRejection', note)
  try {
    await fn()
    await new Promise((resolve) => setTimeout(resolve, afterMs + 20))
  } finally { process.off('unhandledRejection', note) }
  return loose
}

/** El cliente del proxio sin red: cambia sus métodos mientras dura la prueba. */
function offline (t, over = {}) {
  const P = WebSocketProxyClient.prototype
  const all = { connect: async () => {}, getActas: async () => [], close () {}, ...over }
  for (const [name, fn] of Object.entries(all)) t.mock.method(P, name, fn)
}

test('un pedido que no se puede sellar no deja una espera suelta', async (t) => {
  offline(t, { encPubOf: async () => { throw Object.assign(new Error('none'), { code: 'no-encpub' }) } })
  const device = await makeDeviceKey()
  const ask = { master: 'M', proxy: 'ws://nowhere', device, cert: { nonce: 'n' }, acta: { members: [{ pub: 'A', cn: 'vault' }] } }
  const loose = await looseRejections(async () => {
    await assert.rejects(requestDevices({ ...ask, timeoutMs: 40 }), { code: 'vault-unsealable' })
    assert.equal((await checkMembership({ ...ask, timeoutMs: 40 })).code, 'vault-unsealable')
  }, 80)
  assert.deepEqual(loose, [])
})

test('si el plazo vence mientras aún se está mandando, el error llega a quien pidió y a nadie más', async (t) => {
  offline(t, { encPubOf: () => new Promise((resolve, reject) => setTimeout(() => reject(new Error('late')), 80)) })
  const device = await makeDeviceKey()
  const loose = await looseRejections(() => assert.rejects(
    requestDevices({ master: 'M', proxy: 'ws://nowhere', device, cert: {}, acta: { members: [{ pub: 'A', cn: 'vault' }] }, timeoutMs: 20 })), 40)
  assert.deepEqual(loose, [])
})

/** Una bóveda de mentira que contesta el saludo número `answers`; apunta lo que ve pasar. */
async function fakeVault ({ answers = 1 } = {}) {
  const vault = await makeDeviceKey(); const enc = await makeEncKeypair()
  const seen = []
  let listener = null
  const client = {
    seen,
    vault,
    on (_ev, fn) { listener = fn; return () => { listener = null } },
    openWith: () => () => {},
    get listening () { return !!listener },
    sendByPubkey (to, payload, opts) { seen.push({ to, payload, opts }); this.answer(payload) },
    async answer (payload) {
      if (seen.length !== answers) return
      const hello = await openInvite('sn-1', 'guest', payload)
      const body = { op: 'hello', sn: hello.sn, iss: vault.publickey, encPub: enc.encPub, ts: Date.now() }
      const { signature } = await signWithDevice({ privateJwk: vault.privateJwk, data: body })
      listener?.('T', { type: 'vault.hello.ok', body, signature }, { sealed: true })
    }
  }
  return client
}

test('el saludo se repite dentro del plazo, siempre cerrado, y deja de repetirse al contestar', async (t) => {
  const c = await fakeVault({ answers: 3 })
  t.mock.timers.enable({ apis: ['setInterval'] })
  const greeted = greetVault(c, { sn: 'sn-1', iss: c.vault.publickey })
  for (let i = 0; i < 100 && !c.seen.length; i++) await new Promise((resolve) => setTimeout(resolve, 10))
  assert.equal(c.seen.length, 1)
  t.mock.timers.tick(2000); t.mock.timers.tick(2000)
  assert.equal((await greeted).iss, c.vault.publickey)
  t.mock.timers.tick(10000)
  assert.equal(c.seen.length, 3)
  const wire = JSON.stringify(c.seen)
  for (const plain of ['vault.hello', 'sn-1', 'rek']) assert.ok(!wire.includes(plain), `nada en claro: ${plain}`)
  // La primera se guarda en la cola y despierta a la bóveda; las demás no se acumulan.
  assert.deepEqual(c.seen.map((s) => !!s.opts.ephemeral), [false, true, true])
})

test('si la bóveda no contesta nunca, falla en el mismo plazo con su código y no queda nada andando', async () => {
  const c = await fakeVault({ answers: 99 })
  await assert.rejects(greetVault(c, { sn: 'sn-1', iss: c.vault.publickey }, { timeoutMs: 60 }), { code: 'vault-no-reply' })
  assert.equal(c.listening, false)
})

test('un alta que no se puede mandar no deja la espera de la aprobación', async (t) => {
  const c = await fakeVault()
  offline(t, {
    on: (ev, fn) => c.on(ev, fn),
    openWith: () => () => {},
    sendByPubkey: (to, p, o) => c.sendByPubkey(to, p, o),
    sendSealed: async () => { throw Object.assign(new Error('socket closed'), { code: 'closed' }) }
  })
  const loose = await looseRejections(() => assert.rejects(
    enrollDevice({ qr: { sn: 'sn-1', iss: c.vault.publickey, proxy: 'ws://nowhere' }, approveTimeoutMs: 40 }), { code: 'closed' }), 80)
  assert.deepEqual(loose, [])
  assert.equal(c.listening, false)
})
