/**
 * SUBIR POR LA CADENA DE SELLADORAS, como función pura (2026-12-22). El agente de terminal de
 * TerminalCrifaLinux se quedó en un acta anterior a la que metió una selladora nueva, y desde el 8
 * de diciembre negaba con «stale-record» el papel de la #89: `canAdopt` no la deja entrar y el
 * agente no tenía otro camino. La regla de la bóveda del aparato (`adoptActaBySealerChain`) pasa a
 * `canAdoptBySealerChain`, para que el agente use la misma.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Identity, makeDeviceKey } from '../src/node.js'
import { applyChanges, sealActa, canAdopt, canAdoptBySealerChain } from '../vault/acta.js'

test('el acta sellada por una selladora nueva entra por la cadena, y nada colgado de ella', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'acta-chain-pure-'))
  const pc = await Identity.connect({ dir })
  const tel = await makeDeviceKey({ label: 'Agente' })
  await pc.admitMember({ pub: tel.publickey, label: 'Agente', caps: ['sign'] })
  const delAgente = (await pc.profileActa()).acta
  const nube = await makeDeviceKey({ label: 'Nube' })
  await pc.admitMember({ pub: nube.publickey, label: 'Nube', caps: ['sealer', 'sign'] })
  const entra = (await pc.profileActa()).acta
  const a1 = await sealActa({ acta: await applyChanges(entra, [{ op: 'label', pub: tel.publickey, label: 'N1' }], { by: nube.publickey }), privateJwk: nube.privateJwk })
  pc.destroy()

  // Lo que pasaba: la vigente sola no entra.
  assert.equal((await canAdopt({ candidate: a1, current: delAgente })).reason, 'unauthorized-sealer')
  // Sin el eslabón que deja entrar a la Nube, tampoco.
  assert.equal((await canAdoptBySealerChain({ chain: [a1], current: delAgente })).adopt, false)
  // Ni con un eslabón tocado después de sellar.
  const falsa = { ...a1, members: a1.members.slice(0, -1) }
  assert.equal((await canAdoptBySealerChain({ chain: [entra, falsa], current: delAgente })).adopt, false)
  // Nada por delante: no hay nada que adoptar.
  assert.equal((await canAdoptBySealerChain({ chain: [entra], current: entra })).reason, 'nothing-to-adopt')
  // La de verdad: [la que dejó entrar a la Nube, la vigente], en cualquier orden.
  const r = await canAdoptBySealerChain({ chain: [a1, entra], current: delAgente })
  assert.equal(r.adopt, true, r.reason)
  assert.deepEqual(r.adopt && r.links.map((a) => a.seq), [entra.seq, a1.seq])
  fs.rmSync(dir, { recursive: true, force: true })
})
