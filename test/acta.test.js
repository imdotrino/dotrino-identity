/**
 * El acta de perfil: sellador único, cadena `seq`/`prev`, capacidades, renuncia y el
 * caso feo del master obsoleto. Todo sin red ni disco (módulo puro).
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import {
  genesisActa, sealActa, verifyActa, applyChanges, actaHash, canAdopt, canSeal,
  makeRenounce, verifyRenounce, effectiveCaps, memberCan, CAPS, DEVICE_CAPS,
  memberCanReadSecrets, memberScopes, isService, PAIRED_CAPS, capScope, cnScope, VAULT_CN, checkShape,
  CAP_SCOPE, sealersOf, memberEncPub, samePubkey, renounceIsFresh
} from '../vault/acta.js'
import { SESSION_FORBIDDEN } from '../vault/session.js'

/** Una llave de miembro (extractable, para poder firmar en el test con privateJwk). */
async function key () {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey)
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  return { pub: JSON.stringify(publicJwk), privateJwk }
}

/** Atajo: aplica cambios y sella con la llave de quien es master. */
async function step (acta, changes, who) {
  const next = await applyChanges(acta, changes, { by: who.pub })
  return sealActa({ acta: next, privateJwk: who.privateJwk })
}

test('génesis: un miembro, es el master, y verifica', async () => {
  const a = await key()
  const acta = await sealActa({ acta: genesisActa({ pub: a.pub, label: 'PC' }), privateJwk: a.privateJwk })

  assert.equal((await verifyActa({ acta })).ok, true)
  assert.equal(acta.profileId, a.pub, 'el perfil se llama como su primera llave')
  assert.equal(acta.sealedBy, a.pub)
  assert.equal(acta.sealer, undefined, 'el campo ya no existe: sellar es un permiso')
  assert.equal(acta.seq, 1)
  assert.deepEqual(acta.members[0].caps, [...PAIRED_CAPS, 'sealer'], 'el dueño nace pudiendo todo lo suyo, y sellando')
  assert.equal(acta.members[0].cn, null, 'y sin CN, porque no es un servicio')
  assert.equal(canSeal(acta, a.pub), true, 'y sella por el PERMISO, no por un campo')
})

test('admitir: solo el master puede, y la cadena encadena', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })

  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, label: 'Celular', caps: ['store', 'read'] } }], a)
  assert.equal((await verifyActa({ acta: dos })).ok, true)
  assert.equal(dos.seq, 2)
  assert.equal(dos.prev, await actaHash(g), 'prev apunta al acta anterior')
  assert.deepEqual(effectiveCaps(dos, b.pub), ['read', 'store'])
  assert.equal(memberCan(dos, b.pub, 'sign'), false)

  // …y quien no es master no puede cambiar nada.
  await assert.rejects(
    () => applyChanges(dos, [{ op: 'caps', pub: b.pub, caps: [...CAPS] }], { by: b.pub }),
    /not the master/
  )
})

test('no se puede dejar el perfil sin nadie que firme, ni sin nadie que selle', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read'] } }], a)

  await assert.rejects(() => applyChanges(dos, [{ op: 'caps', pub: a.pub, caps: ['read'] }], { by: a.pub }), /no member able to sign/)
  // Ya no hay «no puedes expulsar al master»: sellar es un permiso y el cierre es que no
  // quede NADIE que pueda sellar. Con `b` sin `sign`, aquí salta antes el de firmantes.
  await assert.rejects(() => applyChanges(dos, [{ op: 'remove', pub: a.pub }], { by: a.pub }), /no member able to sign/)
})

/**
 * NO HAY TRASPASO. Sellar es un permiso: se concede y se quita como cualquier otro, y no
 * hay ningún campo que mover (dueño, 2026-08-31: «SEAL es el nuevo master»). Ceder el
 * mando es dar `sella` al otro; dejar de tenerlo es que ÉL te lo quite — nunca tú.
 */
test('ceder el mando es conceder `sella`, y quitárselo lo hace el otro', async () => {
  const disp = await key(); const vault = await key()
  const g = await sealActa({ acta: genesisActa({ pub: disp.pub, label: 'Celular' }), privateJwk: disp.privateJwk })

  const dos = await step(g, [{ op: 'admit', member: { pub: vault.pub, label: 'Bóveda', caps: [...CAPS] } }], disp)
  assert.equal(canSeal(dos, vault.pub), true, 'la bóveda ya puede sellar')
  assert.equal(canSeal(dos, disp.pub), true, 'y el aparato también: ahora mandan los dos')

  // El aparato NO puede quitarse el permiso a sí mismo: dejaría un acta que él mismo
  // firma sin poder firmarla, y no habría vuelta atrás.
  await assert.rejects(() => applyChanges(dos, [{ op: 'caps', pub: disp.pub, caps: ['read'] }], { by: disp.pub }),
    /unable to seal/, 'nadie se quita a sí mismo el sello')

  // Se lo quita la bóveda, que sí pasa los dos filtros.
  const tres = await step(dos, [{ op: 'caps', pub: disp.pub, caps: ['store', 'read'] }], vault)
  assert.equal(canSeal(tres, disp.pub), false, 'ya no sella')
  assert.equal(canSeal(tres, vault.pub), true)
  await assert.rejects(() => applyChanges(tres, [{ op: 'caps', pub: vault.pub, caps: ['read'] }], { by: disp.pub }), /not the master/)
})

test('un acta no puede quedarse sin NADIE que la selle', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  // `b` firma, para que el cierre que salte sea el de SELLADORES y no el de firmantes.
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['sign', 'read'] } }], a)
  // Quitar al único sellador la deja muerta: nunca más se podría cambiar.
  await assert.rejects(() => applyChanges(dos, [{ op: 'remove', pub: a.pub }], { by: a.pub }),
    /nobody able to seal/)
})

test('adopción: nunca hacia atrás, ni sin encadenar, ni de un sellador no autorizado', async () => {
  const a = await key(); const b = await key(); const intruso = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read'] } }], a)

  assert.equal((await canAdopt({ candidate: dos, current: g })).adopt, true)
  assert.equal((await canAdopt({ candidate: g, current: dos })).adopt, false, 'seq menor: jamás')
  assert.equal((await canAdopt({ candidate: dos, current: dos })).reason, 'same-record')

  // Un acta bien formada y bien firmada… pero por alguien que no es el master vigente.
  const falsa = await sealActa({ acta: { ...dos, seq: 3, prev: await actaHash(dos), sealedBy: intruso.pub }, privateJwk: intruso.privateJwk })
  assert.equal((await verifyActa({ acta: falsa })).ok, true, 'la firma cuadra con quien dice haberla sellado…')
  assert.equal((await canAdopt({ candidate: falsa, current: dos })).reason, 'unauthorized-sealer', '…pero ese no era el master')

  // Contigua pero con `prev` que no corresponde.
  const rota = await sealActa({ acta: { ...dos, seq: 3, prev: 'a'.repeat(64) }, privateJwk: a.privateJwk })
  assert.equal((await canAdopt({ candidate: rota, current: dos })).reason, 'not-chained')
})

test('firma manipulada: el acta deja de verificar', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read'] } }], a)

  const manipulada = { ...dos, members: dos.members.map((m) => m.pub === b.pub ? { ...m, caps: [...CAPS] } : m) }
  assert.equal((await verifyActa({ acta: manipulada })).ok, false, 'darse capacidades a mano rompe la firma')
})

test('renuncia: unilateral, solo quita, y no la puede falsificar otro', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: [...CAPS] } }], a)

  const r = await makeRenounce({ member: b.pub, caps: ['sign'], privateJwk: b.privateJwk })
  assert.equal(await verifyRenounce(r), true)
  // `sealer` entra en la lista desde 2026-08-30: sellar es un permiso de aparato, y este
  // miembro los tiene todos. De paso queda probado que una bóveda puede RENUNCIAR a sellar.
  // `sealer` entra desde 2026-08-30, `unattended` desde 2026-09-01, `replica` desde
  // 2026-09-02, `terminal` y `desktop` desde 2026-11-16, `transport` desde 2026-12-06 (`passkeys` estuvo de 2026-09-19 a 2026-10-16, fusionado en `passwords`):
  // son permisos de aparato, y este miembro los tiene TODOS (se admitió con `...CAPS`). Se
  // listan a mano —y no como `CAPS.filter(...)`— para que añadir o quitar un permiso ponga
  // esta prueba en rojo: que la lista cambie sin que nadie lo mire es justo lo que no se quiere.
  assert.deepEqual(effectiveCaps(dos, b.pub, [r]),
    ['admin', 'approve', 'desktop', 'passwords', 'read', 'replica', 'sealer', 'store', 'terminal', 'unattended'],
    'se honra sin tocar el acta')

  // Falsificada por otro miembro: no vale.
  const falsa = await makeRenounce({ member: b.pub, caps: ['sign'], privateJwk: a.privateJwk })
  assert.equal(await verifyRenounce(falsa), false)

  // El master la absorbe: queda en el acta y el seq avanza.
  const tres = await step(dos, [{ op: 'renounce', record: r }], a)
  assert.deepEqual(effectiveCaps(tres, b.pub),
    ['admin', 'approve', 'desktop', 'passwords', 'read', 'replica', 'sealer', 'store', 'terminal', 'unattended'])
  assert.equal(tres.renounced.length, 1)
})

test('renuncia: una repetida no vuelve a quitar lo que el master devolvió después', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read', 'sign'] } }], a)
  const r = await makeRenounce({ member: b.pub, caps: ['sign'], privateJwk: b.privateJwk, now: 1000 })
  assert.equal(renounceIsFresh(dos, r), true)

  const tres = await step(dos, [{ op: 'renounce', record: r }], a)
  assert.deepEqual(effectiveCaps(tres, b.pub), ['read'])
  // El master se lo devuelve: la renuncia sale del acta, pero la fecha se queda.
  const cuatro = await step(tres, [{ op: 'caps', pub: b.pub, caps: ['read', 'sign'] }], a)
  assert.deepEqual(effectiveCaps(cuatro, b.pub), ['read', 'sign'])
  assert.equal(cuatro.members.find((m) => m.pub === b.pub).renouncedAt, 1000)

  // El MISMO registro, capturado y repetido: ni suelto ni absorbido quita nada.
  assert.equal(renounceIsFresh(cuatro, r), false)
  assert.deepEqual(effectiveCaps(cuatro, b.pub, [r]), ['read', 'sign'])
  const cinco = await step(cuatro, [{ op: 'renounce', record: r }], a)
  assert.deepEqual(effectiveCaps(cinco, b.pub), ['read', 'sign'])

  // Una renuncia NUEVA del mismo miembro sí vale.
  const nueva = await makeRenounce({ member: b.pub, caps: ['sign'], privateJwk: b.privateJwk, now: 2000 })
  assert.equal(renounceIsFresh(cuatro, nueva), true)
  assert.deepEqual(effectiveCaps(cuatro, b.pub, [nueva]), ['read'])
  assert.equal((await verifyActa({ acta: cinco })).ok, true)
})

test('una renuncia no puede dejar al perfil sin firmante al absorberse', async () => {
  const a = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const r = await makeRenounce({ member: a.pub, caps: ['sign'], privateJwk: a.privateJwk })
  await assert.rejects(() => applyChanges(g, [{ op: 'renounce', record: r }], { by: a.pub }), /no member able to sign/)
})

test('revocaciones: se apuntan y se podan solas al vencer', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [
    { op: 'admit', member: { pub: b.pub, caps: ['read'] } },
    { op: 'revoke', nonce: 'viva', until: Date.now() + 60000 },
    { op: 'revoke', nonce: 'expired', until: Date.now() - 60000 }
  ], a)
  assert.deepEqual(dos.revoked.map((r) => r.nonce), ['viva'])
})

test('CN: un miembro con cajón abre SU cajón; lo demás son permisos que se le dan o no', async () => {
  const a = await key(); const proxy = await key(); const geo = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub, label: 'PC' }), privateJwk: a.privateJwk })

  // Se admiten dos servicios, cada uno con su nombre y solo su cajón. El cajón lo abre el
  // CN: no hay permiso que darle (dueño, 2026-10-13).
  const dos = await step(g, [
    { op: 'admit', member: { pub: proxy.pub, cn: 'proxy', label: 'proxy', caps: [] } },
    { op: 'admit', member: { pub: geo.pub, cn: 'geo', label: 'geo', caps: [] } }
  ], a)
  assert.deepEqual(dos.members.at(-1).caps, [], 'un servicio puede no llevar ningún permiso')

  assert.equal(isService(dos, proxy.pub), true)
  assert.equal(isService(dos, a.pub), false, 'el dueño es un dispositivo, no un servicio')

  // La frontera del cajón: el proxy solo ve lo del proxy.
  assert.equal(memberCanReadSecrets(dos, proxy.pub, 'proxy'), true)
  assert.equal(memberCanReadSecrets(dos, proxy.pub, 'geo'), false, 'no ve el cajón de otro')
  assert.equal(memberCanReadSecrets(dos, a.pub, 'proxy'), false, 'un dispositivo no tiene cajón')
  assert.deepEqual(memberScopes(dos, proxy.pub), ['vault:secrets:proxy', 'vault:secrets:transport'], 'su cajón y el del transporte, que va a todos')

  // PERMISOS, no tipos (2026-08-22): el cajón no recorta lo demás. Un miembro con CN puede
  // llevar además capacidades de aparato — al admitirlo o después —, y siguen siendo
  // exactamente las que se le dieron, ni una más.
  const tres = await step(dos, [{ op: 'caps', pub: proxy.pub, caps: ['sign'] }], a)
  assert.deepEqual([...effectiveCaps(tres, proxy.pub)].sort(), ['sign'])
  assert.deepEqual([...memberScopes(tres, proxy.pub)].sort(), ['vault:secrets:proxy', 'vault:secrets:transport', 'vault:sign'])
  assert.equal(memberCanReadSecrets(tres, proxy.pub, 'geo'), false, 'firmar no le abre otros cajones')

  const bot = await key()
  // `secrets` ya no es una capacidad: quien la pida no la recibe, y el cajón se abre igual.
  const cuatro = await step(tres, [{ op: 'admit', member: { pub: bot.pub, cn: 'bot', caps: ['sign', 'secrets'] } }], a)
  assert.deepEqual([...cuatro.members.at(-1).caps].sort(), ['sign'])
  assert.equal(memberCanReadSecrets(cuatro, bot.pub, 'bot'), true)
})

/**
 * LAS ACTAS YA SELLADAS LLEVAN LA PALABRA, y se tienen que seguir leyendo: la firma cubre
 * el documento tal cual. Para este lector `secrets` es una palabra que no conoce, así que
 * no cuenta como capacidad — y el cajón lo sigue abriendo el CN.
 */
test('CN: un acta vieja con `secrets` se sigue leyendo, y la palabra no cuenta', async () => {
  const a = await key(); const x = await key(); const sinCn = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [
    { op: 'admit', member: { pub: x.pub, cn: 'proxy', caps: [] } },
    { op: 'admit', member: { pub: sinCn.pub, caps: ['sign'] } }
  ], a)
  // Se mete la palabra en una copia y se vuelve a sellar: tocar un acta firmada rompe la firma.
  const vieja = await sealActa({
    acta: { ...dos, seq: dos.seq + 1, prev: await actaHash(dos), sealedBy: a.pub,
      members: dos.members.map((m) => (m.pub === a.pub ? m : { ...m, caps: [...m.caps, 'secrets'] })) },
    privateJwk: a.privateJwk
  })
  const v = await verifyActa({ acta: vieja })
  assert.equal(v.ok, true, v.reason)
  assert.deepEqual(effectiveCaps(vieja, x.pub), [])
  assert.equal(memberCanReadSecrets(vieja, x.pub, 'proxy'), true)
  assert.deepEqual(memberScopes(vieja, x.pub), ['vault:secrets:proxy', 'vault:secrets:transport'])
  // Sin CN no hay cajón, diga lo que diga la lista.
  assert.equal(memberCanReadSecrets(vieja, sinCn.pub, 'proxy'), false)
  assert.deepEqual(memberScopes(vieja, sinCn.pub), ['vault:secrets:transport', 'vault:sign'])
})

/**
 * LA LLAVE DE COMUNICACIÓN DE LA BÓVEDA NO ABRE NINGÚN CAJÓN. Entra con `cn: 'vault'` y es
 * la que firma con el perfil cerrado: si abriera un cajón, se leerían secretos sin abrir la
 * bóveda. Antes lo impedía no tener `secrets`; ahora lo impide el nombre.
 */
test('CN: el nombre de la propia bóveda no abre ningún cajón, tampoco uno que se llame igual', async () => {
  const a = await key(); const comm = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: comm.pub, cn: VAULT_CN, caps: ['sign'] } }], a)
  assert.equal(memberCanReadSecrets(dos, comm.pub, VAULT_CN), false)
  assert.deepEqual(memberScopes(dos, comm.pub), ['vault:sign'], 'ni lleva el scope de un cajón')
  assert.equal(cnScope(VAULT_CN), null)
  assert.equal(cnScope('proxy'), 'vault:secrets:proxy')
})

test('CN inválido o mezclado: el acta no cuadra', async () => {
  const a = await key(); const x = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })

  await assert.rejects(
    () => applyChanges(g, [{ op: 'admit', member: { pub: x.pub, cn: 'Proxy Mayúsculas', caps: [] } }], { by: a.pub }),
    /invalid CN/
  )
  // Un acta escrita a mano que mezcle las dos cosas no pasa la comprobación de forma.
  // Un miembro con cajón SÍ puede llevar permisos de aparato (permisos, no tipos): eso cuadra.
  const mezclada = { ...g, members: [...g.members, { pub: x.pub, cn: 'proxy', caps: ['sign'], addedAt: Date.now() }] }
  assert.notEqual((await verifyActa({ acta: mezclada })).reason, 'servicio-con-capacidades-de-dispositivo')
})

// --- La capacidad `admin` (consola remota, dotrino-vault/docs/consola-remota.md) ---

test('admin: es de dispositivo, tiene su scope y no se empareja sola', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })

  assert.equal(capScope('admin'), 'vault:admin')
  assert.ok(DEVICE_CAPS.includes('admin'), 'un dispositivo puede administrar')
  assert.ok(!PAIRED_CAPS.includes('admin'), 'pero NO se recibe al emparejar: se concede después')
  // La génesis nace con lo de un aparato MÁS `sella`: es quien funda la cuenta, así que
  // es el primer sellador — y ahora eso es un permiso, no un campo aparte.
  assert.deepEqual([...g.members[0].caps], [...PAIRED_CAPS, 'sealer'], 'nace sin admin, y sellando')
  assert.ok(!g.members[0].caps.includes('admin'), 'admin no se hereda del génesis')

  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read', 'admin'] } }], a)
  assert.ok(memberCan(dos, b.pub, 'admin'))
  assert.ok(memberScopes(dos, b.pub).includes('vault:admin'))
})

/**
 * `passwords` — el gestor de contraseñas. Es un permiso del acta y no una lista aparte
 * de la bóveda: quitar un aparato tiene que ser un solo acto, en un solo sitio.
 */
test('passwords: es de dispositivo, tiene su scope y NO viene con el emparejamiento por defecto', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })

  assert.equal(capScope('passwords'), 'vault:passwords')
  assert.ok(DEVICE_CAPS.includes('passwords'), 'un aparato puede pedir contraseñas')
  assert.ok(!PAIRED_CAPS.includes('passwords'), 'pero no lo recibe cualquier aparato por emparejarse')

  // Estar en el acta NO basta: hay que tener el permiso.
  const soloLee = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read'] } }], a)
  assert.equal(memberCan(soloLee, b.pub, 'passwords'), false, 'estar en el acta bastaba para pedir contraseñas')

  const conPermiso = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read', 'passwords'] } }], a)
  assert.ok(memberCan(conPermiso, b.pub, 'passwords'))
  assert.ok(memberScopes(conPermiso, b.pub).includes('vault:passwords'))
})

/**
 * `passkeys` YA NO EXISTE: se fusionó en `passwords` (dueño, 2026-10-16). Un acta firmada
 * antes que todavía lo nombre se sigue leyendo —el permiso desconocido se ignora— y quien lo
 * tenía, si tenía `passwords`, lo puede todo igual.
 */
test('passkeys se fusionó en passwords: no es un permiso, y un acta vieja que lo nombra sigue valiendo', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })

  assert.ok(!CAPS.includes('passkeys') && !DEVICE_CAPS.includes('passkeys'))
  const vieja = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['passwords', 'passkeys'] } }], a)
  assert.equal(memberCan(vieja, b.pub, 'passwords'), true)
  assert.equal(memberCan(vieja, b.pub, 'passkeys'), false, 'un permiso que ya no existe no da nada')
})

test('admin: un miembro con cajón solo administra si el master se lo da, como cualquier aparato', async () => {
  const a = await key(); const x = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })

  // Es un permiso más: entra solo si el master lo sella, y se ve en el acta.
  const dos = await step(g, [{ op: 'admit', member: { pub: x.pub, cn: 'proxy', caps: [] } }], a)
  assert.deepEqual(dos.members.at(-1).caps, [])
  const tres = await step(dos, [{ op: 'caps', pub: x.pub, caps: ['admin'] }], a)
  assert.deepEqual([...effectiveCaps(tres, x.pub)].sort(), ['admin'])

  // UN PERMISO DESCONOCIDO NO INVALIDA EL ACTA: se ignora (dueño, 2026-09-01). Antes se
  // rechazaba entera, y eso convertía cada permiso nuevo en una rotura de toda la flota —
  // al añadir `unattended`, los aparatos con un pilar anterior se quedaron sin
  // configuración con un acta que estaba perfectamente firmada.
  //
  // Se mete `vuela` en una copia y se vuelve a sellar, porque tocar un acta ya firmada
  // rompe la FIRMA y entonces esto no probaría nada.
  const conRara = await sealActa({
    acta: { ...dos, seq: dos.seq + 1, prev: await actaHash(dos), sealedBy: a.pub,
      members: dos.members.map((m) => (m.pub === x.pub ? { ...m, caps: [...m.caps, 'vuela'] } : m)) },
    privateJwk: a.privateJwk
  })
  assert.equal((await verifyActa({ acta: conRara })).ok, true, 'el acta sigue siendo válida')
  // Y lo desconocido NO CONCEDE NADA: es lo único que hace seguro ignorarlo.
  assert.deepEqual([...effectiveCaps(conRara, x.pub)].sort(), [], 'no se cuenta como capacidad')
  assert.equal(memberCan(conRara, x.pub, 'vuela'), false)
})

test('admin: se puede renunciar (solo quita) y quitar desde el master', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['read', 'admin'] } }], a)

  const r = await makeRenounce({ member: b.pub, caps: ['admin'], privateJwk: b.privateJwk })
  assert.deepEqual(effectiveCaps(dos, b.pub, [r]), ['read'], 'renunciar a administrar es unilateral')

  const tres = await step(dos, [{ op: 'caps', pub: b.pub, caps: ['read'] }], a)
  assert.ok(!memberCan(tres, b.pub, 'admin'), 'el master se la quita')
})

test('renombrar un miembro: cambia el nombre y no toca nada más', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, label: 'Seyacat', caps: ['store', 'read'] } }], a)
  const antes = dos.members.find((m) => m.pub === b.pub)
  assert.equal(antes.label, 'Seyacat', 'entró con el apodo que tenía el usuario ese día')

  const tres = await step(dos, [{ op: 'label', pub: b.pub, label: 'Teléfono de casa' }], a)
  const m = tres.members.find((m) => m.pub === b.pub)
  assert.equal(m.label, 'Teléfono de casa', 'el nombre cambió')
  assert.deepEqual(m.caps, antes.caps, 'los permisos NO se tocan')
  assert.equal(m.cn, antes.cn, 'ni si es un servicio')
  assert.equal((await verifyActa({ acta: tres })).ok, true, 'y el acta sigue verificando')
})

test('renombrar: tope de 60, y a quien no está en el acta se le dice que no', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, label: 'x', caps: ['read'] } }], a)
  const tres = await step(dos, [{ op: 'label', pub: b.pub, label: 'z'.repeat(200) }], a)
  assert.equal(tres.members.find((m) => m.pub === b.pub).label.length, 60)
  await assert.rejects(
    () => applyChanges(tres, [{ op: 'label', pub: 'no-existe', label: 'x' }], { by: a.pub }),
    /not in the record/
  )
})

test('renombrar: solo el master', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, label: 'x', caps: ['read'] } }], a)
  await assert.rejects(() => applyChanges(dos, [{ op: 'label', pub: a.pub, label: 'mio' }], { by: b.pub }), /not the master/)
})

test('conceder de nuevo LIMPIA la renuncia (o sería irreversible)', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, label: 'móvil', caps: ['sign', 'store', 'read'] } }], a)

  // El miembro renuncia a firmar (no pasa por el master: funciona con la bóveda apagada).
  const rec = await makeRenounce({ member: b.pub, caps: ['sign'], privateJwk: b.privateJwk })
  const tres = await step(dos, [{ op: 'renounce', record: rec }], a)
  assert.ok(!effectiveCaps(tres, b.pub).includes('sign'), 'ya no firma')

  // Y el master se lo devuelve. Antes esto NO servía de nada: effectiveCaps seguía
  // restando la renuncia y el permiso no volvía nunca.
  const cuatro = await step(tres, [{ op: 'caps', pub: b.pub, caps: ['sign', 'store', 'read'] }], a)
  assert.ok(effectiveCaps(cuatro, b.pub).includes('sign'), 'el master puede devolvérselo')
  assert.equal(cuatro.renounced.filter((r) => r.member === b.pub).length, 0, 'y la renuncia se limpia')
  assert.equal((await verifyActa({ acta: cuatro })).ok, true)
})

test('conceder OTRA cosa no borra una renuncia que sigue en pie', async () => {
  const a = await key(); const b = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['sign', 'read'] } }], a)
  const rec = await makeRenounce({ member: b.pub, caps: ['sign'], privateJwk: b.privateJwk })
  const tres = await step(dos, [{ op: 'renounce', record: rec }], a)
  // Le dan `store`, que no es lo que renunció: la renuncia a firmar sigue.
  const cuatro = await step(tres, [{ op: 'caps', pub: b.pub, caps: ['read', 'store'] }], a)
  assert.ok(!effectiveCaps(cuatro, b.pub).includes('sign'), 'sigue sin firmar')
  assert.equal(cuatro.renounced.filter((r) => r.member === b.pub).length, 1, 'la renuncia sigue escrita')
})

// --- Llave de CIFRADO del miembro (`encPub`) ---------------------------------

/** Una llave de cifrado (ECDH P-256) como la que registra un servicio. */
async function encKey () {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const j = await crypto.subtle.exportKey('jwk', pair.publicKey)
  return JSON.stringify({ kty: j.kty, crv: j.crv, x: j.x, y: j.y })
}

test('encPub: se valida la FORMA, y se acepta que falte', async () => {
  const a = await key(); const s = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub, label: 'PC' }), privateJwk: a.privateJwk })

  // Sin llave: se admite igual. Es lo que permite que un acta anterior a esto siga
  // verificando en vez de dejar el vault sin arrancar.
  const sinLlave = await step(g, [{ op: 'admit', member: { pub: s.pub, cn: 'proxy', caps: [] } }], a)
  assert.equal((await verifyActa({ acta: sinLlave })).ok, true)
  assert.equal(sinLlave.members.find((m) => m.pub === s.pub).encPub, null)

  // Con llave válida: entra tal cual.
  const enc = await encKey()
  const b = await key()
  const conLlave = await step(g, [{ op: 'admit', member: { pub: b.pub, cn: 'geo', caps: [], encPub: enc } }], a)
  assert.equal(conLlave.members.find((m) => m.pub === b.pub).encPub, enc)

  // Basura: NO pasa. Una encPub mal formada es un miembro al que nadie puede
  // sellarle nada, y el fallo saldría mucho después, al intentarlo.
  for (const malo of ['no-es-json', JSON.stringify({ kty: 'RSA' }), JSON.stringify({ kty: 'EC', crv: 'P-384', x: 'a', y: 'b' })]) {
    const roto = { ...conLlave, members: conLlave.members.map((m) => (m.pub === b.pub ? { ...m, encPub: malo } : m)) }
    assert.equal(checkShape(roto), 'invalid-encpub', `deberia rechazar: ${malo}`)
  }
})

test('encpub: registra la llave de un miembro YA admitido, sin tocarle nada mas', async () => {
  const a = await key(); const s = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub, label: 'PC' }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: s.pub, cn: 'proxy', label: 'proxy1', caps: [] } }], a)

  const enc = await encKey()
  const tres = await step(dos, [{ op: 'encpub', pub: s.pub, encPub: enc }], a)
  const antes = dos.members.find((m) => m.pub === s.pub)
  const ahora = tres.members.find((m) => m.pub === s.pub)

  assert.equal((await verifyActa({ acta: tres })).ok, true)
  assert.equal(ahora.encPub, enc)
  // Lo que NO debe moverse: es todo el sentido de que exista esta operación en vez
  // de re-enrolar (re-enrolar cambia la pub y con ella se pierde el cajón de variables).
  assert.equal(ahora.pub, antes.pub, 'la pubkey no se toca')
  assert.equal(ahora.cn, antes.cn)
  assert.equal(ahora.label, antes.label)
  assert.deepEqual(ahora.caps, antes.caps)
  assert.equal(ahora.addedAt, antes.addedAt)

  // Reemplazar la llave (rotarla) también vale.
  const otra = await encKey()
  const cuatro = await step(tres, [{ op: 'encpub', pub: s.pub, encPub: otra }], a)
  assert.equal(cuatro.members.find((m) => m.pub === s.pub).encPub, otra)

  // Y no se le puede poner llave a un desconocido, ni meter basura.
  const x = await key()
  await assert.rejects(() => step(cuatro, [{ op: 'encpub', pub: x.pub, encPub: otra }], a), /not in the record/)
  await assert.rejects(() => step(cuatro, [{ op: 'encpub', pub: s.pub, encPub: 'basura' }], a), /invalid encryption key/)
})

test('remote: los pedidos de aprobación viajan por vault.secrets (la tabla local de MSG los conoce)', async () => {
  const { VAULT_MSG } = await import('../vault/remote.js')
  assert.equal(VAULT_MSG.SECRETS, 'vault.secrets')
  assert.equal(VAULT_MSG.SECRETS_RESULT, 'vault.secrets.result')
})

/**
 * EL PERMISO `replica`: REPARTIR SIN DECIDIR, y sobre todo SIN LEER.
 *
 * Un replicador guarda el acta y los sobres y los entrega cuando la bóveda no está. Dos
 * reglas del dueño (2026-09-02) y ninguna se negocia:
 *
 *   1. se enrola en el acta como cualquier aparato — es un permiso más;
 *   2. **recibe todos los sobres que se generen, y ninguno sellado PARA él.**
 *
 * La segunda es la que hace que repartir no sea leer, igual que con la llave de sellado
 * (`dotrino-vault/test/llave-de-transporte-sin-sobres.test.mjs`). Si algún día se le
 * envolviera una CEK, repartir la capacidad de servir repartiría la de leer y todo el
 * reparto de roles se caería sin que nadie lo notara.
 */
test('replica: reparte, y no puede nada de lo que decide', async () => {
  const master = await key()
  const repl = await key()
  const g = genesisActa({ pub: master.pub, sealPub: master.pub })
  const acta = await step(g, [{ op: 'admit', member: { pub: repl.pub, caps: ['replica'], label: 'replicador' } }], master)

  assert.equal(memberCan(acta, repl.pub, 'replica'), true)
  for (const cap of ['sealer', 'admin', 'sign', 'read', 'store', 'secrets', 'approve', 'passwords', 'unattended']) {
    assert.equal(memberCan(acta, repl.pub, cap), false, `un replicador no puede «${cap}»`)
  }
  // Lo que lo separa de una SEGUNDA BÓVEDA, que es la otra pieza y se conserva.
  assert.equal(sealersOf(acta).includes(repl.pub), false, 'un replicador NO es sellador')
})

/**
 * SIN `encPub` NO HAY A DÓNDE ENVOLVER, y esa es la garantía: es estructural, no una
 * comprobación que alguien pueda olvidarse de hacer. Un replicador entra al acta sin llave
 * de cifrado, así que no existe camino por el que le llegue un sobre abierto.
 */
test('a un replicador no se le puede envolver nada: entra sin llave de cifrado', async () => {
  const master = await key()
  const repl = await key()
  const g = genesisActa({ pub: master.pub, sealPub: master.pub })
  const acta = await step(g, [{ op: 'admit', member: { pub: repl.pub, caps: ['replica'], label: 'replicador' } }], master)

  const m = acta.members.find((x) => x.pub === repl.pub)
  assert.equal(m.encPub, null, 'sin `encPub` no hay destinatario posible')
  // Y no lee secretos de ningún cajón: no tiene `cn`.
  assert.equal(memberCanReadSecrets(acta, repl.pub, 'proxy'), false)
})

test('replica está en las listas de permisos, o la pantalla no lo enseña', () => {
  // La TUI dibuja los permisos desde una lista escrita a mano y ya dejó invisibles a
  // `sealer`, `unattended` y `secrets` durante semanas. Esto ata la lista al pilar.
  assert.ok(CAPS.includes('replica'))
  assert.ok(DEVICE_CAPS.includes('replica'))
  assert.equal(CAP_SCOPE.replica, 'vault:replica')
  assert.equal(capScope('replica'), 'vault:replica')
})

/**
 * QUÉ ES PÚBLICO Y QUÉ ES PRIVADO EN EL PERFIL (`dotrino-vault/docs/datos-del-perfil.md`).
 *
 * La regla no es nueva: es la que ya decidía `publicMe()` —lo que marcaste visible es lo
 * que ve quien pregunta desde fuera—. Lo que cambia es que ahora esa marca decide **cómo se
 * guarda**: en claro o en sobre. Por eso vale la pena atarla con una prueba: si alguien la
 * toca, un dato sensible podría pasar a guardarse legible sin que nadie lo note.
 */
test('lo sensible es privado por defecto y lo demás público, como siempre', async () => {
  const { profileFieldClasses } = await import('../vault/core.js')
  const clases = profileFieldClasses({
    nickname: 'seyacat',
    nombres: 'Santiago',
    telefono: '+593999',
    direccion: 'una calle',
    email: 'a@b.c'
  })
  assert.equal(clases.nickname, 'public', 'el apodo es de la tarjeta')
  assert.equal(clases.nombres, 'public')
  assert.equal(clases.email, 'public')
  // Sensibles: OCULTOS salvo que su marca diga que sí, explícitamente.
  assert.equal(clases.telefono, 'private', 'el teléfono no se enseña salvo que tú lo digas')
  assert.equal(clases.direccion, 'private')

  const conTelefono = profileFieldClasses({ telefono: '+593999', telefonoVisible: true })
  assert.equal(conTelefono.telefono, 'public', 'y si lo dices, se enseña')

  const sinNombre = profileFieldClasses({ nombres: 'Santiago', nombresVisible: false })
  assert.equal(sinNombre.nombres, 'private', 'lo normal se puede esconder')
})


/**
 * LA LLAVE DE CIFRADO DE UN MIEMBRO. El dato existía desde que un aparato se enrola, pero
 * no la función: cada consumidor repetía el `.find()` y comparaba pubkeys con `===`.
 */
test('memberEncPub devuelve la llave del miembro, y null cuando no la hay', async () => {
  const a = await key(); const b = await key()
  const enc = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const ej = await crypto.subtle.exportKey('jwk', enc.publicKey)
  const encPub = JSON.stringify({ kty: ej.kty, crv: ej.crv, x: ej.x, y: ej.y })

  const g = await sealActa({ acta: genesisActa({ pub: a.pub, encPub }), privateJwk: a.privateJwk })
  const dos = await step(g, [{ op: 'admit', member: { pub: b.pub, caps: ['sign'] } }], a)

  assert.equal(memberEncPub(dos, a.pub), encPub)
  // Un miembro SIN llave de cifrado devuelve null, y eso no es un repliegue: es el dato
  // que falta dicho en voz alta. A ése no se le puede sellar nada, y hay que parar ahí.
  assert.equal(memberEncPub(dos, b.pub), null)
  assert.equal(memberEncPub(dos, (await key()).pub), null, 'quien no es miembro tampoco')
  assert.equal(memberEncPub(null, a.pub), null)
})

test('memberEncPub encuentra al miembro aunque el JWK venga escrito de otra forma', async () => {
  const a = await key()
  const enc = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const ej = await crypto.subtle.exportKey('jwk', enc.publicKey)
  const encPub = JSON.stringify({ kty: ej.kty, crv: ej.crv, x: ej.x, y: ej.y })
  const g = await sealActa({ acta: genesisActa({ pub: a.pub, encPub }), privateJwk: a.privateJwk })

  const j = JSON.parse(a.pub)
  const alReves = JSON.stringify({ y: j.y, x: j.x, crv: j.crv, kty: j.kty })
  assert.notEqual(alReves, a.pub, 'el test no prueba nada si los strings ya son iguales')
  assert.equal(samePubkey(a.pub, alReves), true)
  assert.equal(memberEncPub(g, alReves), encPub, 'con === esto habría dicho que no es miembro')
  assert.equal(samePubkey(a.pub, (await key()).pub), false)
})

test('la llave de comunicación dice de qué bóveda es, y solo ella puede decirlo', async () => {
  const a = await key(); const c = await key(); const d = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  // Al admitirla…
  const dos = await step(g, [{ op: 'admit', member: { pub: c.pub, label: 'esta bóveda', cn: VAULT_CN, caps: ['sign'], vault: a.pub } }], a)
  assert.equal(dos.members.find((m) => m.pub === c.pub).vault, a.pub)
  assert.equal((await verifyActa({ acta: dos })).ok, true)
  // …o después, a una que entró sin el campo.
  const tres = await step(dos, [{ op: 'admit', member: { pub: d.pub, label: 'otra', cn: VAULT_CN, caps: ['sign'] } }], a)
  assert.equal(tres.members.find((m) => m.pub === d.pub).vault, undefined)
  const cuatro = await step(tres, [{ op: 'vault', pub: d.pub, vault: a.pub }], a)
  assert.equal(cuatro.members.find((m) => m.pub === d.pub).vault, a.pub)
  // Un aparato o un servicio no es una bóveda.
  const e = await key()
  await assert.rejects(() => applyChanges(cuatro, [{ op: 'admit', member: { pub: e.pub, caps: ['read'], vault: a.pub } }], { by: a.pub }), /only the vault communication key/)
  await assert.rejects(() => applyChanges(cuatro, [{ op: 'vault', pub: a.pub, vault: a.pub }], { by: a.pub }), /only the vault communication key/)
  assert.equal(checkShape({ ...cuatro, members: cuatro.members.map((m) => (m.pub === a.pub ? { ...m, vault: a.pub } : m)) }), 'invalid-vault')
})

/**
 * `terminal` y `desktop`: abrir consolas y usar el escritorio de tus máquinas (dueño,
 * 2026-11-16). Se conceden como cualquier otro permiso, y `sign` no los implica: es justo
 * lo que se vino a quitar — antes bastaba firmar para tener una shell en todas las máquinas.
 */
test('terminal y desktop: permisos de aparato, y sign no los implica', async () => {
  const master = await key(); const tel = await key(); const pc = await key()
  const g = await sealActa({ acta: genesisActa({ pub: master.pub }), privateJwk: master.privateJwk })
  assert.ok(DEVICE_CAPS.includes('terminal') && DEVICE_CAPS.includes('desktop'))
  const acta = await step(g, [
    { op: 'admit', member: { pub: tel.pub, caps: ['sign', 'terminal', 'desktop'], label: 'telefono' } },
    { op: 'admit', member: { pub: pc.pub, caps: ['sign'], label: 'pc' } }
  ], master)
  assert.equal(memberCan(acta, tel.pub, 'terminal'), true)
  assert.equal(memberCan(acta, tel.pub, 'desktop'), true)
  assert.equal(memberCan(acta, pc.pub, 'terminal'), false)
  assert.equal(memberCan(acta, pc.pub, 'desktop'), false)
})

test('transport: el cajón `transport` lo lee todo aparato de la cuenta, sin permiso (y la llave de la bóveda no)', async () => {
  const a = await key(); const b = await key(); const c = await key(); const s = await key(); const v = await key()
  const g = await sealActa({ acta: genesisActa({ pub: a.pub }), privateJwk: a.privateJwk })
  const acta = await step(g, [
    // Un acta del 2026-12-06 puede traer el permiso viejo: se ignora y no cambia nada.
    { op: 'admit', member: { pub: b.pub, caps: ['sign', 'transport'] } },
    { op: 'admit', member: { pub: c.pub, caps: ['sign'] } },
    { op: 'admit', member: { pub: s.pub, cn: 'proxy', caps: [] } },
    { op: 'admit', member: { pub: v.pub, cn: 'vault', caps: ['sign'] } }
  ], a)
  assert.equal(memberCanReadSecrets(acta, b.pub, 'transport'), true)
  assert.equal(memberCanReadSecrets(acta, c.pub, 'transport'), true, 'sin permiso, igual')
  assert.equal(memberCanReadSecrets(acta, s.pub, 'transport'), true, 'un servicio también es de la cuenta')
  assert.equal(memberCanReadSecrets(acta, v.pub, 'transport'), false, 'la llave de comunicación de la bóveda no recibe cajones')
  assert.equal(memberCan(acta, b.pub, 'transport'), false, 'ya no es un permiso')
  // Abre ESE cajón y ningún otro.
  assert.equal(memberCanReadSecrets(acta, c.pub, 'proxy'), false)
  assert.ok(memberScopes(acta, c.pub).includes('vault:secrets:transport'))
  assert.ok(memberScopes(acta, s.pub).includes('vault:secrets:proxy'))
  assert.ok(memberScopes(acta, s.pub).includes('vault:secrets:transport'))
  assert.ok(!memberScopes(acta, v.pub).includes('vault:secrets:transport'))
  assert.equal(capScope('transport'), null)
})
