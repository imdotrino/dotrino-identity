/**
 * LO QUE UN APARATO LE PIDE A SU BÓVEDA VA SELLADO, Y LO QUE ELLA CONTESTA TAMBIÉN.
 *
 * El proxio no cifra (CONVENCIONES §4.1): una petición firmada pero sin sellar llevaba en
 * claro el `machine` del aparato, el cajón que pedía, el método del almacén o el id del
 * pedido que se aprobaba — todo legible para quien opere el proxio (regla `encrypted` de la
 * auditoría, dueño 2026-10-26: *nada viaja en claro por la red*).
 *
 * El diseño, sin cripto nueva — es el sellado del pilar (`sendSealed` de
 * `@dotrino/proxy-client`, que es `wrapForMember` de `./content.js`):
 *
 *   · **La petición ENTERA** (`{ type, data, signature, cert }`) se sella a la llave de
 *     cifrado del transporte de cada bóveda de la cuenta. Esas bóvedas son los miembros del
 *     acta con `cn: 'vault'` (sus llaves de comunicación), y su llave de cifrado la anuncia
 *     cada una firmada al identificarse; el pilar la averigua y verifica la firma. Fuera
 *     del sobre queda solo lo que el proxio necesita para enrutar: a quién va
 *     (`to_publickey`, la cuenta) y si timbra (`quiet`).
 *   · **Se enruta a la cuenta** (`dest`), no a cada bóveda: así sigue despertando a la que
 *     duerme (la de la Nube) y llega a todas, como antes. Va un sobre por bóveda y cada una
 *     abre solo el suyo.
 *   · **La respuesta vuelve sellada a una llave de un solo uso** (`rek`), que va DENTRO de lo
 *     firmado: solo quien abrió la petición la conoce, así que una respuesta sellada a ella
 *     solo pudo armarla la bóveda. La privada no sale del cliente de esta llamada.
 *
 * SIN SOBRE NO SALE NADA (dueño, 2026-12-23: «nada tiene que pasar en claro», nunca). Si no hay
 * a quién sellarle (el acta no nombra la llave de comunicación de ninguna bóveda, o ninguna la
 * anuncia) se para con `vault-unsealable`; y una respuesta sin sellar no se acepta. Hasta el
 * 2026-12-15 hubo un plazo en que las dos cosas se toleraban: ya no existe, ni con el reloj
 * atrasado. Lo cubre `test/vault-seal.test.mjs`.
 */

import * as content from './content.js'
import { VAULT_CN, canAdopt } from './acta.js'
import { verifyDeviceSig } from './capabilities.js'
export { VAULT_CN }

/** @param {string} message @param {string} code */
const withCode = (message, code) => Object.assign(new Error(message), { code })

/**
 * Las llaves de comunicación de las bóvedas de la cuenta, según el acta.
 * @param {import('./acta.js').MaybeActa} acta
 * @returns {string[]}
 */
export function vaultKeysOf (acta) {
  return [...new Set((acta?.members || [])
    .filter((m) => m && m.cn === VAULT_CN && typeof m.pub === 'string' && m.pub)
    .map((m) => /** @type {string} */ (m.pub)))]
}

/**
 * EL ACTA MÁS NUEVA QUE ENCADENA CON LA MÍA, de la copia que guarda el proxio
 * (`getActas`, websocket-proxy ≥ 1.10.0). Sin esto, un aparato con el acta atrasada le
 * sellaría a una llave de comunicación que la bóveda ya cambió, y la petición se perdería
 * en silencio: la bóveda no puede abrirla y no sabe de quién era.
 *
 * No se fía del proxio: cada acta tiene que verificarse y encadenar con la anterior aceptada
 * (`canAdopt`, la regla de siempre). Un proxio que no guarda actas (`no-acta-cache`) no es un
 * fallo: se sigue con la que ya se tenía, que es la verificada. Cualquier otro error se dice.
 * @param {any} client  un cliente de `@dotrino/proxy-client`
 * @param {import('./acta.js').MaybeActa} acta
 * @returns {Promise<import('./acta.js').MaybeActa>}
 */
export async function latestActa (client, acta) {
  if (!acta?.profileId || typeof acta.seq !== 'number' || typeof client?.getActas !== 'function') return acta
  let newer
  try { newer = await client.getActas(acta.profileId, { sinceSeq: acta.seq }) } catch (e) {
    if (/** @type {{ code?: string } | null | undefined} */ (e)?.code === 'no-acta-cache') return acta
    throw e
  }
  let current = acta
  for (const candidate of [...(newer || [])].filter((a) => typeof a?.seq === 'number' && a.seq > acta.seq).sort((a, b) => a.seq - b.seq)) {
    if ((await canAdopt({ candidate, current })).adopt) current = candidate
  }
  return current
}

/**
 * Manda `payload` a la bóveda SELLADO.
 *
 * @param {any} client  un cliente de `@dotrino/proxy-client` (o el local, `client.local`)
 * @param {object} o
 * @param {string} o.dest  a qué llave se enruta (la cuenta, o `to`)
 * @param {string|null} [o.to]  una bóveda concreta (su llave de comunicación): solo a ella
 * @param {import('./acta.js').MaybeActa} [o.acta]  el acta de la cuenta que este aparato ya aceptó: de ella (o de una
 *   más nueva que encadene con ella, `latestActa`) salen las bóvedas
 * @param {object} o.payload  `{ type, data, signature, cert }`
 * @param {boolean} [o.quiet]  no timbra a una bóveda dormida
 * @returns {Promise<{ sealed:number, why?:string }>}
 */
export async function sendToVault (client, { dest, to = null, acta = null, payload, quiet = false }) {
  // A LA APP DE LA BÓVEDA (`app: 'vault'`): por pubkey, lo que no dice app el proxio se lo daba a
  // todas las apps de esa llave y las timbraba a todas (el messenger timbraba por pedidos a la
  // bóveda y luego los tiraba, 2026-12-11).
  const opts = { app: 'vault', ...(quiet ? { quiet: true } : {}) }
  // EL SOCKET DE ESTA MÁQUINA no toca la red (escalón 1 del transporte): no hay a quién
  // esconderle nada, y ahí la bóveda no tiene llave de cifrado que anunciar.
  if (client?.local) { client.sendByPubkey(dest, payload, opts); return { sealed: 0, why: 'local' } }
  const keys = to ? [to] : vaultKeysOf(await latestActa(client, acta))
  /** @type {{ key: string, peerEncPub: string }[]} */
  const sealed = []
  let lastError = null
  for (const k of keys) {
    try { sealed.push({ key: k, peerEncPub: await client.encPubOf(k) }) } catch (e) { lastError = e }
  }
  // CADA SOBRE A LA LLAVE DE SU BÓVEDA, no todos a `dest`. `dest` es la maestra de la bóveda que
  // firmó el papel, y una bóveda se ata en el proxio con su llave de comunicación y con el
  // `profileId` (la maestra de la PRIMERA): la maestra de una hermana no la escucha nadie. Un
  // aparato con el papel renovado por una hermana (la Nube, otra máquina) mandaba todo a una
  // dirección muerta y la cuenta no contestaba con las bóvedas encendidas (la tableta de
  // Seyacat, 2026-12-05). Regla del dueño: contesta la bóveda que esté encendida.
  if (sealed.length) {
    for (const { key, peerEncPub } of sealed) await client.sendSealed([key], payload, { peerEncPub, ...opts })
    return { sealed: sealed.length }
  }
  const why = keys.length ? (/** @type {{ code?: string } | null} */ (lastError)?.code || 'no-encpub') : 'no-vault-key'
  throw withCode(`cannot seal the request to the vault (${why}): update the vault, or let this device see the current record`, 'vault-unsealable')
}

/**
 * ¿Se acepta esta respuesta? Sellada, siempre. Por el socket de esta máquina, siempre. En claro,
 * nunca: `false` es ignorarla.
 * @param {{ meta?: { sealed?: boolean } | null, local?: boolean }} args
 * @returns {boolean}
 */
export function acceptReply ({ meta, local = false }) {
  return local || !!meta?.sealed
}

/** Cada cuánto se repite el saludo a una bóveda que calla, dentro del mismo plazo total. */
const GREET_AGAIN_MS = 2_000

/**
 * EMPEZAR A EMPAREJARSE SIN DECIR NADA EN CLARO. El aparato no conoce todavía a la bóveda: lo que
 * comparten es la invitación. El saludo va cerrado con ella (`sealInvite`) y lleva dentro la llave
 * de un solo uso (`rek`) a la que la bóveda sella todo lo que contesta; la bóveda dice, firmado, a
 * qué llave se le sella el resto. El `sn` ya no viaja, y nadie más ve el nombre del aparato.
 *
 * NO HAY REPLIEGUE AL CLARO: una bóveda anterior no entiende el saludo y no contesta, y eso se dice
 * (`vault-no-reply`). Bajar al claro cuando no contestan dejaría que el proxio forzara la bajada.
 *
 * @param {any} client  un cliente de `@dotrino/proxy-client` (≥ 0.84.0), ya conectado
 * @param {{ sn: string, conn?: string, iss?: string, proxy?: string, acct?: string, m?: any }} qr
 * @param {{ timeoutMs?: number }} [opts]
 * @returns {Promise<{ iss: string, proxy: string | undefined, acct: string, m: any, rek: string,
 *   send: (payload: object) => Promise<void>, close: () => void }>}
 *   `rek`: va dentro de lo que se le manda (en lo firmado, si va firmado); `send`: sella a la bóveda
 *   y se lo manda; `close`: suelta la llave de la respuesta.
 */
export async function greetVault (client, qr, { timeoutMs = 15000 } = {}) {
  if (!qr?.sn || !(qr.conn || qr.iss)) throw withCode('that invitation is not complete', 'bad-invite')
  const { makeEncKeypair, sealInvite, isEncPub, setSealingPrimitives } = await import('@dotrino/proxy-client')
  // El sobre lo cierra y lo abre `content.js`, que es de aquí: se le da en vez de dejar que lo busque
  // por nombre, que no lo encuentra cuando este paquete corre desde su propio repo (y entonces lo que
  // contesta la bóveda no se abre y parece que no contestó).
  setSealingPrimitives(content)
  const rk = await makeEncKeypair()
  const greeting = await sealInvite(qr.sn, 'guest', { type: 'vault.hello', sn: qr.sn, rek: rk.encPub })
  /** @type {string | null} */
  let target = null
  // Con `iss` ya se sabe a qué llave escribir: la cita se quema al canjearla, y quien preguntó antes
  // el nombre de la cuenta ya la gastó.
  if (!qr.iss) {
    const r = await client.redeemPairingCode(qr.conn)
    if (!r?.ok || !r.instance) throw withCode(r?.error || 'that pairing code is no longer valid', 'bad-invite')
    target = r.instance
  }
  const close = client.openWith(rk.privateKey)
  try {
    const body = await new Promise((resolve, reject) => {
      const off = client.on('message', (/** @type {string} */ _f, /** @type {any} */ p, /** @type {any} */ meta) => {
        if (!acceptReply({ meta, local: !!client.local })) return
        // Un «no» de mi bóveda (la invitación ya no vale): solo puede sellarme quien abrió el saludo.
        if (p?.type === 'vault.error') { done(); reject(withCode(p.error || 'the vault refused the invitation', p.code || 'bad-invite')) }
        if (p?.type !== 'vault.hello.ok') return
        const b = p.body
        verifyDeviceSig({ publickey: b?.iss, data: b, signature: p.signature }).catch(() => false).then((ok) => {
          if (!ok || b.sn !== qr.sn || (qr.iss && b.iss !== qr.iss)) return   // no es la de esta invitación
          done()
          if (isEncPub(b.encPub)) resolve(b)
          else reject(withCode('the vault does not say which key to seal to: update the vault', 'vault-unsealable'))
        })
      })
      const t = setTimeout(() => { done(); reject(withCode('the vault did not answer: the invitation may have expired, or the vault needs an update', 'vault-no-reply')) }, timeoutMs)
      const done = () => { off(); clearTimeout(t); clearInterval(again) }
      // SE REPITE DENTRO DEL MISMO PLAZO: el saludo se pierde si la bóveda se está apagando o
      // reconectando. Es el mismo sobre cerrado, y contestarlo dos veces no cambia nada en la bóveda.
      // Las repeticiones por llave van `ephemeral`: la primera ya queda en la cola y la despierta.
      const greet = (repeat = false) => {
        try {
          if (target) client.send(target, greeting)
          else client.sendByPubkey(qr.iss, greeting, { app: 'vault', ...(repeat ? { ephemeral: true } : {}) })
        } catch (e) { done(); reject(e) }
      }
      const again = setInterval(() => greet(true), GREET_AGAIN_MS)
      greet()
    })
    return {
      iss: body.iss,
      proxy: body.proxy || qr.proxy,
      acct: body.acct || '',
      m: body.m || qr.m,
      rek: rk.encPub,
      // POR SU LLAVE y no por la conexión del saludo: el dueño puede tardar minutos en teclear el
      // código, y si la bóveda reconecta entretanto su dirección ya es otra.
      send: (payload) => client.sendSealed([body.iss], payload, { peerEncPub: body.encPub, pilar: true, app: 'vault' }),
      close
    }
  } catch (e) { close(); throw e }
}
