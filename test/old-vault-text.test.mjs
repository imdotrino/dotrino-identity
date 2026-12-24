/** Quien tiene una bóveda anterior a la 0.209.0 lee qué hacer, en su idioma (`vault/oldVaultText.js`). */
import test from 'node:test'
import assert from 'node:assert/strict'
import { oldVaultText } from '../vault/oldVaultText.js'

test('emparejar con una bóveda que no contesta: en su idioma, qué hacer y qué pasa en Mac y Windows', () => {
  const es = oldVaultText({ method: 'vaultPair', code: 'vault-no-reply', lang: 'es-EC' })
  assert.match(es, /anterior a la 0\.209\.0, actualízala/)
  assert.match(es, /En Mac y Windows todavía no hay versión nueva/)
  const en = oldVaultText({ method: 'vaultPair', code: 'vault-no-reply', lang: 'en-US' })
  assert.match(en, /older than 0\.209\.0, update it/)
  assert.match(en, /no new version for Mac and Windows yet/)
})

test('entrar con contraseña tiene el suyo: no habla de invitaciones', () => {
  assert.doesNotMatch(oldVaultText({ method: 'loginWithPassword', code: 'no-answer', lang: 'es' }), /invitación/)
})

test('lo demás conserva su error: otro código, u otro pedido con el mismo código', () => {
  assert.equal(oldVaultText({ method: 'vaultPair', code: 'ALREADY_PAIRED', lang: 'es' }), null)
  assert.equal(oldVaultText({ method: 'vaultStore', code: 'vault-no-reply', lang: 'es' }), null)
  assert.equal(oldVaultText({ method: 'constructor', code: 'vault-no-reply', lang: 'es' }), null)
  assert.equal(oldVaultText({ method: 'vaultPair', lang: 'es' }), null)
})
