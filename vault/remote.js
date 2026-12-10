/**
 * Enrolamiento de ESTE dispositivo contra el vault del usuario (lado dispositivo).
 *
 * Corre dentro del iframe de identidad (o headless en Node): genera la sub-clave `D`
 * —cuya privada NUNCA sale de la identidad—, hace el emparejamiento ENDURECIDO por el
 * proxy (ver dotrino-vault/docs/pairing-protocol.md) y devuelve el cert ya validado.
 *
 * Flujo: genera un código de 6 dígitos, lo MUESTRA y manda solo su COMPROMISO dentro del
 * ENROLL firmado con D (prueba de posesión) → el dueño tipea el código en la bóveda, que
 * lo comprueba contra el compromiso y solo entonces firma → el dispositivo acepta el cert
 * si le ECHAN su código y lo valida (firmado por la maestra que vio en el QR, y para SU clave).
 *
 * No reimplementa cripto: usa `@dotrino/identity/capabilities`. Transporte:
 * `@dotrino/proxy-client` (importado perezosamente; solo se carga al emparejar).
 */
import { makeDeviceKey, signWithDevice, verifyDeviceSig, makePairingCode, commitCode, keyLabel } from './capabilities.js'
import { checkVaultReply, accountMismatch, sealersOf } from './acta.js'
import { cleanMachine, browserMachine } from './machine.js'
import { sendToVault, acceptReply } from './vaultSeal.js'

const MSG = {
  HELLO: 'vault.hello',
  HELLO_OK: 'vault.hello.ok',
  ENROLL: 'vault.enroll',
  ENROLL_CHALLENGE: 'vault.enroll.challenge',
  ENROLLED: 'vault.enrolled',
  // --- camino A (la cuenta del aparato pasa a vivir en la bóveda) ---
  // La bóveda, en vez del cert, manda QUIÉN es ella para que el aparato la meta en su
  // acta; el aparato responde con el acta sellada y la bóveda devuelve la definitiva.
  ENROLL_ADOPT: 'vault.enroll.adopt',
  ACTA_SEALED: 'vault.acta.sealed',
  ACTA_ADOPTED: 'vault.acta.adopted',
  REVOKED: 'vault.revoked',
  // «¿sigo siendo de esta casa?»: la única pregunta que la bóveda atiende SIN certificado.
  CHECK: 'vault.check',
  CHECKED: 'vault.checked',
  // Consola remota: administrar el perfil desde un dispositivo (scope `vault:admin`).
  ADMIN: 'vault.admin',
  ADMIN_RESULT: 'vault.admin.result',
  ADMIN_EVENT: 'vault.admin.event',
  // Renuncia: el miembro se quita capacidades a sí mismo y la bóveda la sella en el acta.
  RENOUNCE: 'vault.renounce',
  RENOUNCE_RESULT: 'vault.renounce.result',
  // Pedidos de aprobación y llaves SSH del teléfono: van por el canal de secretos
  // (`op: approvals | approve | deny | ssh.keys | ssh.key.add | ssh.key.rm`).
  SECRETS: 'vault.secrets',
  SECRETS_RESULT: 'vault.secrets.result',
  ERROR: 'vault.error'
}
export { MSG as VAULT_MSG }

/**
 * Un aparato enrolado: su llave (en JWK, CryptoKey o un firmador externo) y su máquina.
 * @typedef {{ publickey: string, privateJwk?: JsonWebKey, privateKey?: import('./capabilities.js').SigningKey | null,
 *   sign?: (text: string) => Promise<string>, machine?: any, label?: string, deviceId?: string }} DeviceKey
 */
/**
 * Lo que se usa del cliente del proxio (`@dotrino/proxy-client`), o del local que imita su forma.
 * @typedef {{ local?: boolean, token?: string | null,
 *   on (event: string, fn: (from: string, payload: any, meta?: any) => void): () => unknown,
 *   send? (to: string, payload: any): void,
 *   sendByPubkey (to: string | string[], payload: any, opts?: any): void,
 *   identify? (envelope: { data: any, signature: string, cert?: any, acta?: any }): Promise<any>,
 *   connect? (): Promise<unknown>, identifyAs? (args: any): Promise<unknown>,
 *   redeemPairingCode? (code: string): Promise<any>,
 *   close (): void }} VaultClient
 */
/**
 * Con qué se habla con la bóveda emparejada.
 * @typedef {{ master: string, proxy: string, device: DeviceKey, cert: any, acta?: any,
 *   onRevoked?: (() => void) | null, timeoutMs?: number, to?: string | null }} PairingContext
 */

/**
 * ¿Es AUTÉNTICO este `vault.revoked`? Solo lo es si va firmado por la maestra PINEADA al
 * emparejar, es para ESTE dispositivo y no ha caducado. Es la única puerta al autoborrado:
 * un `vault.error` con la palabra «revocado» no borra nada (cierra el wipe-DoS, ver
 * `dotrino-vault/docs/pairing-protocol.md §2.3`).
 * @param {{ body: any, signature: unknown, master: string, devicePubkey: string, currentNonce?: string | null }} args
 * @returns {Promise<boolean>}
 */
export async function isAuthenticRevoke ({ body, signature, master, devicePubkey, currentNonce = null }) {
  if (!body || body.op !== 'revoke' || typeof signature !== 'string') return false
  if (body.sub !== devicePubkey) return false
  if (typeof body.exp === 'number' && Date.now() > body.exp) return false
  // Y tiene que hablar del certificado que este aparato usa AHORA. Un certificado se
  // retira también cuando NO pasa nada malo: renovar retira el anterior, y cambiar
  // permisos obliga a renovar. Sin esta comprobación, el aviso de «tu papel viejo ya no
  // vale» borraba el enlace con la bóveda entero: dabas «administra» a un aparato y el
  // aparato desaparecía solo, como si lo hubieran echado. El proxy encola 24 h, así que
  // el aviso puede llegar mucho después de haber renovado.
  if (currentNonce && typeof body.nonce === 'string' && body.nonce !== currentNonce) return false
  return verifyDeviceSig({ publickey: master, data: body, signature })
}

/**
 * Identifica la conexión bajo la pubkey de este dispositivo. Además de hacerlo
 * direccionable, es lo que hace que el proxy le entregue lo que tenía ENCOLADO (24 h) —
 * entre otras cosas, un `vault.revoked` emitido mientras estaba apagado.
 * @param {VaultClient} client
 * @param {DeviceKey} device
 * @param {{ cert?: any, acta?: any }} [opts]
 */
async function identifyAsDevice (client, device, { cert = null, acta = null } = {}) {
  if (!client.token) return
  const data = { op: 'identify', publickey: device.publickey, token: client.token, ts: Date.now() }
  const { signature } = await signWithDevice({ privateJwk: device.privateJwk, privateKey: device.privateKey, publickey: device.publickey, sign: device.sign, data })
  // cert → el proxy enruta lo dirigido a la maestra; acta → lo dirigido a la PERSONA.
  // Con `token` es el cliente del proxio, que siempre tiene `identify`.
  await /** @type {NonNullable<VaultClient['identify']>} */ (client.identify)({ data, signature, cert, acta })
}


/**
 * La respuesta al `hello` va firmada y con el `sn` DENTRO de lo firmado. Comprobarlo
 * ata la respuesta a ESTA sesión: no vale la de otro emparejamiento ni la de otra
 * bóveda. Ojo con lo que NO prueba: cualquiera puede firmar con una llave suya, así
 * que esto no dice que sea TU bóveda — eso lo dice el código de 6 dígitos, que solo
 * aprende la bóveda donde tú lo tecleas.
 * @param {any} p
 * @param {string} sn
 * @returns {Promise<any>}
 */
async function verifyHello (p, sn) {
  const b = p?.body
  if (!b?.iss || b.sn !== sn) throw new Error('the vault answered a different pairing')
  if (!(await verifyDeviceSig({ publickey: b.iss, data: b, signature: p.signature }))) {
    throw new Error('the vault reply is not properly signed')
  }
  return b
}


/**
 * Canjea la CITA del QR: devuelve la dirección real de la conexión de la bóveda. El
 * código se quema al usarse, así que esto va una sola vez por emparejamiento.
 * @param {VaultClient} client
 * @param {string} code
 * @returns {Promise<string>}
 */
async function redeemCode (client, code) {
  const r = await /** @type {NonNullable<VaultClient['redeemPairingCode']>} */ (client.redeemPairingCode)(code)
  if (!r?.ok || !r.instance) throw new Error(r?.error || 'that pairing code is no longer valid')
  return r.instance
}

/**
 * ¿LO DICE MI BÓVEDA, DE ESTA SESIÓN? Lo que va a la cuenta lo reciben todas sus bóvedas y
 * cualquiera que lo vea pasar puede contestar. Un reto o un error solo cuentan firmados con la
 * maestra de la invitación (`iss`) y con el `sn` de esta sesión (2026-10-18: sin esto, un
 * `vault.error` de cualquiera tumbaba el alta). Mismo contrato que `fromMyVault` en
 * `@dotrino/vault/service`.
 * @param {any} p
 * @param {any} qr
 * @returns {Promise<boolean>}
 */
async function fromMyVault (p, qr) {
  const b = p?.signed
  if (!p?.vsig || !b || typeof b !== 'object' || !qr?.iss) return false
  if (b.iss !== qr.iss || b.sn !== qr.sn || b.type !== p.type) return false
  try { return await verifyDeviceSig({ publickey: qr.iss, data: b, signature: p.vsig }) } catch (_) { return false }
}

/**
 * «¿Quién eres?» del QR corto: devuelve `{ iss, proxy, acct, m }` de la bóveda.
 * @param {VaultClient} client
 * @param {any} qr
 * @returns {Promise<{ iss: string, proxy: string, acct: string, m: any }>}
 */
async function askVault (client, qr) {
  const target = await redeemCode(client, qr.conn)
  return new Promise((resolve, reject) => {
    const off = client.on('message', (_from, p) => {
      // Un error aquí no se puede verificar (aún no se sabe quién es la bóveda): no cuenta.
      if (p?.type === MSG.HELLO_OK) { done(); verifyHello(p, qr.sn).then((b) => resolve({ iss: b.iss, proxy: b.proxy || qr.proxy, acct: b.acct || '', m: b.m || qr.m }), reject) }
    })
    const t = setTimeout(() => { done(); reject(new Error('the vault did not answer: that code may have expired')) }, 15000)
    const done = () => { off(); clearTimeout(t) }
    try { /** @type {NonNullable<VaultClient['send']>} */ (client.send)(target, { type: MSG.HELLO, sn: qr.sn }) } catch (e) { done(); reject(e) }
  })
}

/**
 * @param {Object} opts
 * @param {{v?:number, iss?:string, proxy?:string, token?:string, sn:string, conn?:string, acct?:string, m?:any}} opts.qr  QR v2 del vault.
 * @param {(c:{deviceId:string, code:string})=>void} [opts.onChallenge]  Para mostrar el código a tipear en el PC.
 * @param {string[] | null} [opts.requireCaps]  permisos del acta sin los que este aparato no entra (`sealer`
 *   para una bóveda): si la invitación no los da, se para antes del código (`missing-caps`).
 * @param {string} [opts.label]
 * @param {number} [opts.approveTimeoutMs]  Espera de la aprobación humana (def 3 min).
 * @param {string | null} [opts.account]  si viene (`pubkeyId` del perfil, 64 hex), SOLO entra en esa cuenta:
 *   se comprueba al llegar el reto, antes de enseñar el código (`wrong-account`).
 * @param {any} [opts.device]
 * @param {any} [opts.continuity]
 * @param {string | null} [opts.encPub]
 * @param {string} [opts.intent]
 * @param {string | null} [opts.profileId]
 * @param {((m: { pub: string, encPub: string | null, label: string }) => any) | null} [opts.onAdopt]
 * @param {any} [opts.machine]
 * @returns {Promise<{device: any, cert: any, master:string, proxy:string, deviceId:string, account:string, acta?: any, adopted?: boolean}>}
 */
export async function enrollDevice ({ qr, device, onChallenge, label = '', continuity = null, encPub = null, approveTimeoutMs = 180000, intent = 'join', profileId = null, onAdopt = null, machine = undefined, account = null, requireCaps = null } = /** @type {any} */ ({})) {
  if (!qr?.sn || !(qr.iss || qr.conn)) throw new Error('invalid qr: missing vault or nonce')
  const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
  const client = new WebSocketProxyClient({ url: qr.proxy || 'wss://proxy.dotrino.com', enableWebRTC: false, autoReconnect: false })
  await client.connect()
  try {
    // QR CORTO: no trae la llave, solo la dirección de la bóveda en el proxy. Se le
    // pregunta quién es, punto a punto, presentando el `sn`; solo contesta si esa sesión
    // de emparejamiento sigue abierta. Lo que acredita la llave no es el QR: es la firma
    // del certificado y el código de 6 dígitos, que solo aprende la bóveda donde lo tecleas.
    if (!qr.iss) qr = { ...qr, ...(await askVault(client, qr)) }
    // Con el QR corto la bóveda acaba de decir quién es (`askVault`): desde aquí hay `iss`.
    const iss = /** @type {string} */ (qr.iss)
    // Por defecto genera una sub-clave nueva; pero el iframe pasa SU PROPIA llave de
    // identidad (P) como `device` → el cert delega tu identidad y hay UNA sola (signData/
    // identify/cert son la misma P).
    const dev = device || await makeDeviceKey({ label })
    const deviceId = await keyLabel(dev.publickey)
    // El DISPOSITIVO genera el código y manda solo su COMPROMISO (no el código). El vault
    // aprende el código únicamente cuando vos lo tipeás en el PC → aprobar exige tener el dispositivo.
    const code = makePairingCode()
    // Se manda el COMPROMISO del código, nunca el código. El vault lo aprende solo cuando lo
    // tipeas, recompone el compromiso y únicamente entonces firma el cert → aprobar exige
    // haber leído el código de ESTA pantalla. Y al ECHARLO de vuelta, el dispositivo confía:
    // una bóveda falsa no conoce el código y no puede enrolarlo.
    const commit = await commitCode({ code, dpub: dev.publickey, sn: qr.sn })
    // `continuity`: si esta identidad ya existía, va firmada por ella misma para que lo
    // que hizo antes se pueda seguir atribuyendo a la misma persona (ver acta.js).
    // `encPub`: la llave de CIFRADO de este dispositivo. Sin ella la bóveda no puede
    // envolverle la clave de contenido del perfil, y entraría sin poder leer nada.
    // `intent` (V7 de `vinculacion-de-cuentas.md`): va DENTRO de lo firmado, y la bóveda
    // rechaza el que no coincida con el modo con el que ella abrió el emparejamiento. Así
    // ninguno de los dos puede hacer, a mitad de camino, algo distinto de lo que el humano
    // vio anunciado en las dos pantallas.
    // DÓNDE CORRE (`machine.js`), para que la bóveda lo reconozca en su lista. Quien llama
    // puede pasarlo (lo sabe mejor); si no, se mira el navegador. `null` es no decir nada.
    const maquina = cleanMachine(machine === undefined ? browserMachine() : machine)
    const adopting = intent === 'adopt'
    if (adopting && typeof onAdopt !== 'function') throw new Error('enrollDevice(adopt): missing onAdopt')
    const data = {
      op: 'enroll', dpub: dev.publickey, token: qr.token || qr.sn, sn: qr.sn, commit, label, ts: Date.now(), intent,
      ...(adopting && profileId ? { profileId } : {}),
      ...(continuity ? { continuity } : {}), ...(encPub ? { encPub } : {}),
      ...(maquina ? { machine: maquina } : {})
    }
    // `dev.sign`: la llave vive fuera (el chip del teléfono) y solo se le pide la firma.
    const { signature } = await signWithDevice({ privateJwk: dev.privateJwk, privateKey: dev.privateKey, publickey: dev.publickey, sign: dev.sign, data })

    const enrolled = new Promise((resolve, reject) => {
      let sellando = false
      const off = client.on('message', async (_from, p) => {
        if (!p || typeof p !== 'object') return
        if ((p.type === MSG.ENROLL_CHALLENGE || p.type === MSG.ERROR) && !await fromMyVault(p, qr)) return
        if (p.type === MSG.ENROLL_CHALLENGE) {
          if (account) {
            const why = await accountMismatch(p.signed?.chain, iss, account)
            if (why) { cleanup(); reject(Object.assign(new Error(why), { code: 'wrong-account' })); return }
          }
          // LOS PERMISOS CON LOS QUE VA A ENTRAR, antes de enseñar el código: la bóveda alojada de
          // Seyacat entró sin `sella` y quedó como un aparato más (2026-10-27). Una bóveda que no
          // los dice es anterior a vault 0.109.2: no se sabe, así que no se entra.
          if (requireCaps?.length) {
            const caps = p.signed?.caps
            const faltan = Array.isArray(caps) ? requireCaps.filter((c) => !caps.includes(c)) : requireCaps
            if (faltan.length) {
              cleanup()
              reject(Object.assign(new Error(Array.isArray(caps)
                ? `the invitation does not give this device ${faltan.join(', ')}: make another one with that permission`
                : 'the vault that invites does not say which permissions this device gets (it may need an update)'), { code: 'missing-caps', missing: faltan }))
              return
            }
          }
          try { onChallenge?.({ deviceId, code }) } catch (_) {}
        }
        // El vault ECHA el código que tipeaste; aceptamos SOLO si coincide con el que generamos.
        // (Un código distinto = un vault que no lo conoce → lo ignoramos y seguimos esperando.)
        else if (p.type === MSG.ENROLLED) { if (p.code === code) { cleanup(); resolve(p) } }
        // CAMINO A · la bóveda dice quién es (con el código de vuelta, misma defensa que el
        // ENROLLED): este aparato la admite en SU acta, le envuelve la clave de contenido y
        // le traspasa el mando, todo en un solo `seq`, y le manda el acta sellada.
        else if (p.type === MSG.ENROLL_ADOPT && adopting) {
          if (p.code !== code || sellando) return
          sellando = true
          Promise.resolve(/** @type {NonNullable<typeof onAdopt>} */ (onAdopt)({ pub: p.pub, encPub: p.encPub || null, label: p.label || '' }))
            .then((acta) => { client.sendByPubkey(iss, { type: MSG.ACTA_SEALED, acta, code }) })
            .catch((e) => { cleanup(); reject(e) })
        }
        // La bóveda ya se vio como sellador y devuelve el acta definitiva (con los certs
        // re-emitidos, §D9). Es la que este aparato adopta.
        else if (p.type === MSG.ACTA_ADOPTED && adopting) { cleanup(); resolve(p) }
        else if (p.type === MSG.ERROR) { cleanup(); reject(new Error(p.error)) }
      })
      const t = setTimeout(() => { cleanup(); reject(new Error('timeout waiting for approval at the vault')) }, approveTimeoutMs)
      const cleanup = () => { off(); clearTimeout(t) }
    })
    client.sendByPubkey(iss, { type: MSG.ENROLL, data, signature })
    const res = await enrolled

    // Camino A: aquí no hay cert que validar — este aparato NO delega su identidad, sigue
    // siendo la cuenta. Lo que vuelve es el acta ya sellada por la bóveda.
    if (adopting) {
      if (!res.acta) throw new Error('the vault did not return the adopted record')
      if (res.acta.sealer !== qr.iss) throw new Error('the record is sealed by a vault other than the one you saw')
      return { device: dev, cert: null, master: iss, proxy: /** @type {string} */ (qr.proxy), deviceId, acta: res.acta, adopted: true, account: qr.acct || '' }
    }

    // Validación estricta antes de guardar (cierra inyección de cert / sustitución de maestra).
    //
    // EL ACTA VIAJA CON EL PAPEL y hace falta para juzgarlo: el cert lleva el `seq` del acta
    // con el que se emitió, y quien lo emitió tiene que ser SELLADORA de ese acta. Lo que se
    // fija ya no es la LLAVE que firma —con varias selladoras puede ser otra del mismo
    // perfil— sino el PERFIL: el del QR, que es el que el usuario vio.
    //
    // (Aquí vivía el margen de reloj: el cert lo sellaba la bóveda con SU reloj y lo validaba
    // este aparato con el suyo, y 850 ms de diferencia bastaban para no poder enrolarse. Sin
    // vencimiento no hay ventana que ajustar y el problema no puede volver.)
    //
    // Se juzga contra la llave de LA BÓVEDA con la que hablas, no contra el `profileId`:
    // eso solo coincidía en una cuenta que nació en esa bóveda, y dejaba fuera a quien se
    // emparejaba con una segunda bóveda o con una que adoptó la cuenta (`checkVaultReply`).
    const chk = await checkVaultReply({ acta: res.acta, cert: res.cert, vault: qr.iss, sub: dev.publickey, justSealed: true })
    if (!chk.ok) throw new Error('the vault reply does not check out: ' + chk.reason)
    // `account`: el nombre que la bóveda dio a la cuenta. Con la invitación corta no viene en
    // el QR sino en el `hello`, así que solo lo sabe esto — y sin él, quien tiene varias
    // cuentas en un aparato no sabe de cuál es cada cosa.
    return { device: dev, cert: res.cert, master: iss, proxy: /** @type {string} */ (qr.proxy), deviceId, acta: res.acta || null, account: qr.acct || '' }
  } finally { try { client.close() } catch (_) {} }
}

/**
 * Pide a la MAESTRA (en el vault del PC) que firme `payload`, adjuntando el cert de
 * delegación de este dispositivo. La maestra nunca sale del vault: vuelve solo la
 * firma. Requiere que el vault esté online.
 * @param {PairingContext & { payload: any }} args
 * @returns {Promise<{ signature:string, publickey:string }>}  publickey = la maestra.
 */
export async function requestSign ({ master, proxy, device, cert, acta = null, payload, onRevoked, timeoutMs = 15000 } = /** @type {any} */ ({})) {
  const res = await vaultRpc({
    acta,
    master, proxy, device, cert, onRevoked, timeoutMs,
    sendType: 'vault.sign', okType: 'vault.signed', data: { op: 'sign', payload }
  })
  return { signature: res.signature, publickey: res.publickey }
}

/**
 * Cuánto se espera el aviso FIRMADO de expulsión después de que la bóveda conteste
 * «revoked». Corto a propósito: es el tiempo de un mensaje que ya viene en camino, no una
 * espera de verdad.
 */
const REVOKE_GRACE_MS = 1500

/**
 * Helper genérico: una RPC al vault firmada por D + cert, esperando `okType`.
 *
 * Se identifica al conectar para que el proxy entregue lo ENCOLADO: si mientras el
 * dispositivo estaba apagado la bóveda emitió un `vault.revoked` firmado, llega aquí y se
 * ejecuta el autoborrado (`onRevoked`) tras verificar la firma contra la maestra pineada.
 */
/**
 * EL ERROR DE LA BÓVEDA, CON LO QUE TRAE. Se rechazaba con `new Error(p.error)` a secas y
 * se perdían el `code` y —desde que se puede abrir a distancia— el freno: cuántos intentos
 * van y cuánto hay que esperar. Sin eso, quien llama solo puede emparejar por el TEXTO, que
 * es justo lo que rompe en silencio cuando alguien lo traduce («los errores son un
 * contrato»), y el admin reintenta contra una puerta que ya no responde sin saber por qué.
 * @param {any} p
 * @returns {Error & { code?: string, reason?: string, tries?: number, waitSec?: number }}
 */
function vaultError (p) {
  const e = /** @type {Error & { code?: string, reason?: string, tries?: number, waitSec?: number }} */ (new Error(p?.error || 'vault error'))
  if (p?.code) e.code = p.code
  if (p?.reason) e.reason = p.reason
  if (p?.tries != null) e.tries = p.tries
  if (p?.waitSec != null) e.waitSec = p.waitSec
  return e
}

/**
 * LA BÓVEDA DE ESTE MISMO NAVEGADOR, sin dar la vuelta por el proxio.
 *
 * Cuando esta pestaña o esta extensión ES la bóveda (`@dotrino/vault`, `startBrowserVault`),
 * lo que el aparato le pide a su bóveda —administrar, aprobar, firmar— va directo al núcleo
 * que corre aquí. Es el mostrador local del binario en el navegador: el MISMO protocolo, la
 * misma firma y el mismo certificado, comprobados igual. Alcanzar el atajo no autoriza nada.
 *
 * `open(onReply)` → `{ send(payload), close() }`. Lo registra quien levanta la bóveda.
 */
/** @type {Map<string, (onReply: (reply: any) => void) => { send (payload: any): void, close (): void }>} */
const localVaults = new Map()
/**
 * @param {string} master
 * @param {(onReply: (reply: any) => void) => { send (payload: any): void, close (): void }} open
 * @returns {() => void}
 */
export function registerLocalVault (master, open) {
  if (typeof master !== 'string' || typeof open !== 'function') throw new Error('registerLocalVault: master and open are required')
  localVaults.set(master, open)
  return () => { if (localVaults.get(master) === open) localVaults.delete(master) }
}

/**
 * Un cliente con la forma del del proxio que habla con la bóveda local.
 * @param {(onReply: (reply: any) => void) => { send (payload: any): void, close (): void }} open
 * @returns {VaultClient}
 */
function localClient (open) {
  const handlers = new Set()
  const chan = open((reply) => { for (const h of [...handlers]) { try { h('local', reply) } catch (_) {} } })
  return {
    // El mismo proceso (la consola de la pestaña que ES la bóveda): no toca la red, así que no
    // hay nada que sellar (`vaultSeal.js`).
    local: true,
    connect: async () => {},
    identifyAs: async () => {},
    on (ev, fn) {
      if (ev !== 'message') return () => {}
      /** @param {string} from @param {any} payload */
      const h = (from, payload) => fn(from, payload, { local: true })
      handlers.add(h)
      return () => handlers.delete(h)
    },
    sendByPubkey (_to, payload) { chan.send(payload) },
    close () { handlers.clear(); chan.close() }
  }
}

/**
 * El cliente para hablar con `master`: el local si esa bóveda corre aquí, y si no el del proxio.
 * @param {string} proxy
 * @param {string | null | undefined} master
 * @param {{ myEncPrivateKey?: CryptoKey | null }} [opts]
 * @returns {Promise<VaultClient>}
 */
async function clientFor (proxy, master, { myEncPrivateKey = null } = {}) {
  const open = master ? localVaults.get(master) : null
  if (open) return localClient(open)
  const { WebSocketProxyClient } = await import('@dotrino/proxy-client')
  // `myEncPrivateKey` SIN `myEncPub`: abre la respuesta sellada a la llave de un solo uso de
  // esta llamada, y no anuncia nada — anunciarla pisaría la llave de cifrado del aparato.
  // `inbox: false`: es una CONSULTA. Se identifica con la llave del aparato, pero no es donde
  // ese aparato recibe; sin esto el proxio le entregaba (y le vaciaba de la cola) lo que iba a
  // la app del aparato, y se perdía (smoke:messenger-ladder, 2026-12-09). La bóveda le contesta
  // a su token, que le llega igual.
  const client = new WebSocketProxyClient({ url: proxy, enableWebRTC: false, autoReconnect: false, inbox: false, ...(myEncPrivateKey ? { myEncPrivateKey } : {}) })
  await client.connect()
  return client
}

/**
 * La llave de un solo uso con la que vuelve sellada la respuesta (`vaultSeal.js`).
 * @returns {Promise<{ privateKey: CryptoKey, publicKey: CryptoKey, encPub: string }>}
 */
async function makeReplyKey () {
  const { makeEncKeypair } = await import('@dotrino/proxy-client')
  return makeEncKeypair()
}

const warnOnce = (() => {
  /** @type {Set<string>} */
  const told = new Set()
  return (/** @type {string} */ line) => { if (told.has(line)) return; told.add(line); try { console.warn(line) } catch (_) {} }
})()

/**
 * @param {PairingContext & { sendType: string, okType: string, data: Record<string, any>, quiet?: boolean }} args
 * @returns {Promise<any>}
 */
async function vaultRpc ({ master, to = null, proxy, device, cert, acta = null, sendType, okType, data, onRevoked, timeoutMs = 15000, quiet = false }) {
  // `to`: a qué llave se escribe, si no es la maestra. Con dos bóvedas en la cuenta, la
  // maestra del perfil las alcanza a todas; la llave de comunicación de una, solo a ella.
  const dest = to || master
  if (!master || !proxy || !(device?.privateJwk || device?.privateKey || typeof device?.sign === 'function') || !cert) throw new Error('missing pairing data')
  // LA RESPUESTA VUELVE SELLADA a esta llave, que va dentro de lo firmado (`vaultSeal.js`).
  const rk = await makeReplyKey()
  const client = await clientFor(proxy, dest, { myEncPrivateKey: rk.privateKey })
  try {
    try { await identifyAsDevice(client, device, { cert, acta }) } catch (_) { /* sin identify seguimos: solo perdemos la cola */ }
    const signed = { ...data, rek: rk.encPub, publickey: device.publickey, ts: Date.now(), ...(cleanMachine(device.machine) ? { machine: cleanMachine(device.machine) } : {}) }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, privateKey: device.privateKey, publickey: device.publickey, sign: device.sign, data: signed })
    // UN «NO» DE UNA BÓVEDA NO ES EL DE LA CUENTA (2026-12-07). La petición va a TODAS las
    // bóvedas del acta, y una atrasada contesta «stale-record» a un papel más nuevo que su acta
    // mientras la que está al día contesta bien. Tomar el primer error como definitivo dejaba a
    // la terminal de Seyacat sin el cajón `transport` porque la Lambda iba en la #85 y el PC en
    // la #89. Ahora un error solo cierra la petición cuando han fallado todas a las que se
    // escribió; si al vencer el plazo hubo alguno, se rechaza con ese y no con «no contesta».
    /** @type {number | null} */
    let expected = null
    /** @type {any[]} */
    const errors = []
    /** @type {(e: any) => void} */
    let fail = () => {}
    const pending = new Promise((resolve, reject) => {
      /** @type {ReturnType<typeof setTimeout> | undefined} */
      let graceTimer
      fail = (e) => { cleanup(); reject(e) }
      const off = client.on('message', (_f, p, meta) => {
        if (!p || typeof p !== 'object') return
        if (p.type === MSG.REVOKED) {
          isAuthenticRevoke({ body: p.body, signature: p.signature, master, devicePubkey: device.publickey, currentNonce: cert?.nonce || null })
            .then((ok) => { if (ok) { try { onRevoked?.() } catch (_) {} } })
            .catch(() => {})
          return
        }
        if (p.type === okType) {
          if (!acceptReply({ meta, local: !!client.local, type: okType, warn: warnOnce })) return
          cleanup(); resolve(p)
        } else if (p.type === 'vault.error') {
          // «Te echaron» llega en DOS mensajes: este error (que no va firmado, así que no
          // puede borrar nada — wipe-DoS) y el `vault.revoked` FIRMADO, que es el único que
          // sí. Cerrar el socket al recibir el primero era llegar a cerrar la puerta justo
          // antes que el segundo, y entonces el aparato se quedaba con la cuenta puesta
          // hasta vaya a saber cuándo. Se le da un respiro corto para recogerlo.
          if (/\brevoked\b/.test(p.error || '') && !graceTimer) {
            graceTimer = setTimeout(() => { cleanup(); reject(vaultError(p)) }, REVOKE_GRACE_MS)
            return
          }
          errors.push(p)
          if (expected !== null && errors.length >= expected) { cleanup(); reject(vaultError(p)) }
        }
      })
      const t = setTimeout(() => {
        cleanup()
        reject(errors.length ? vaultError(errors[errors.length - 1]) : Object.assign(new Error('the vault did not reply (is it running?)'), { code: 'vault-no-reply' }))
      }, timeoutMs)
      const cleanup = () => { off(); clearTimeout(t); clearTimeout(graceTimer) }
    })
    // `quiet`: no despierta a una bóveda dormida (la Nube); si duerme, lo recibe al despertar.
    // SELLADA a cada bóveda de la cuenta: fuera del sobre solo queda a quién va.
    const sent = await sendToVault(client, { dest, to, acta, payload: { type: sendType, data: signed, signature, cert }, quiet, warn: warnOnce })
    expected = Math.max(1, sent?.sealed || 1)
    if (errors.length >= expected) fail(vaultError(errors[errors.length - 1]))
    return await pending
  } finally { try { client.close() } catch (_) {} }
}

/**
 * PREGUNTA SIN CERTIFICADO: «¿sigo estando en el acta?».
 *
 * Es el único camino que le queda al aparato que perdió su papel — sin cert no puede
 * firmar, ni leer, ni renovar, así que tampoco podía enterarse de que lo habían echado y se
 * quedaba enseñando una cuenta que ya no era suya. Va firmada con SU llave, que es lo que
 * el acta nombra.
 *
 * La bóveda contesta sí o no, y nada más. Si el no viene acompañado del aviso FIRMADO de
 * expulsión, ESE es el que borra la cuenta aquí (`onRevoked`); el «no» pelado no borra
 * nada, como cualquier otro mensaje sin firma.
 * @param {{ master: string, proxy: string, device: DeviceKey, acta?: any, onRevoked?: (() => void) | null, timeoutMs?: number }} args
 * @returns {Promise<{ in?: boolean, wiped?: boolean, error?: string, code?: string }>}
 */
export async function checkMembership ({ master, proxy, device, acta = null, onRevoked, timeoutMs = 12000 } = /** @type {any} */ ({})) {
  if (!master || !proxy || !(device?.privateJwk || device?.privateKey || typeof device?.sign === 'function')) throw new Error('missing device data')
  const rk = await makeReplyKey()
  const client = await clientFor(proxy, master, { myEncPrivateKey: rk.privateKey })
  try {
    // Identificarse hace además que el proxy entregue lo ENCOLADO (un aviso de cuando
    // estaba apagado, si todavía está dentro de las 24 h).
    try { await identifyAsDevice(client, device) } catch (_) {}
    const data = { op: 'check', rek: rk.encPub, publickey: device.publickey, ts: Date.now(), ...(cleanMachine(device.machine) ? { machine: cleanMachine(device.machine) } : {}) }
    const { signature } = await signWithDevice({ privateJwk: device.privateJwk, privateKey: device.privateKey, publickey: device.publickey, sign: device.sign, data })
    const res = await new Promise((resolve) => {
      let settled = false
      /** @param {{ in?: boolean, wiped?: boolean, error?: string, code?: string }} v */
      const done = (v) => { if (!settled) { settled = true; cleanup(); resolve(v) } }
      const off = client.on('message', (_f, p, meta) => {
        if (!p || typeof p !== 'object') return
        if (p.type === MSG.REVOKED) {
          isAuthenticRevoke({ body: p.body, signature: p.signature, master, devicePubkey: device.publickey, currentNonce: null })
            .then((ok) => { if (ok) { try { onRevoked?.() } catch (_) {} ; done({ in: false, wiped: true }) } })
            .catch(() => {})
          return
        }
        if (p.type === MSG.CHECKED) { if (acceptReply({ meta, local: !!client.local, type: MSG.CHECKED, warn: warnOnce })) done({ in: !!p.in }) }
        else if (p.type === MSG.ERROR) done({ error: p.error })
      })
      const t = setTimeout(() => done({ error: 'the vault did not reply' }), timeoutMs)
      const cleanup = () => { off(); clearTimeout(t) }
      sendToVault(client, { dest: master, acta, payload: { type: MSG.CHECK, data, signature }, warn: warnOnce })
        .catch((e) => done({ error: e.message, code: e.code }))
    })
    return res
  } finally { try { client.close() } catch (_) {} }
}

/**
 * Lee/escribe el store de hilos+aperturas EN el vault (con el cert del dispositivo).
 * @param {PairingContext & { method: string, args?: any, enc?: any, wake?: boolean }} args
 * @returns {Promise<any>}
 */
export async function requestStore ({ master, proxy, device, cert, acta = null, method, args, enc, onRevoked, wake = true } = /** @type {any} */ ({})) {
  // `enc`: argumentos cifrados con la clave de contenido del perfil (el proxy no los ve).
  const data = enc ? { op: 'store', method, enc } : { op: 'store', method, args: args || {} }
  const res = await vaultRpc({ master, proxy, device, cert, acta, onRevoked, quiet: !wake, sendType: 'vault.store', okType: 'vault.store.result', data })
  return res.result
}

/** Lo que tarda en dejar de valer una respuesta de cajón (la misma ventana que los servicios). */
/** El pilar de la bóveda en una variable: ver PILAR_VAULT en core.js. */
const PILAR_VAULT = '@dotrino/vault'
const DRAWER_FRESH_MS = 5 * 60 * 1000

/**
 * UN CAJÓN QUE ESTE APARATO PUEDE LEER, tal como lo sirve la bóveda: hoy el de `transport`,
 * que se reparte por el permiso del mismo nombre (`dotrino-proxy-client/docs/transporte-del-perfil.md`).
 *
 * Va por `vault.secrets`, el mismo mostrador que usan los servicios, con `publicOnly`: las
 * variables del transporte se guardan públicas para que pedirlas no haga sonar el teléfono.
 * La respuesta se comprueba con el mismo código que en un servicio (`verifyResponder` de
 * `@dotrino/vault/drawer`). Devuelve el bundle SIN abrir: lo abre quien tiene la llave.
 * @param {PairingContext & { ns: string, timeoutMs?: number }} args
 * @returns {Promise<{ sealed: any, acta: any }>}
 */
export async function requestDrawer ({ master, proxy, device, cert, acta = null, ns, onRevoked, timeoutMs = 20000 } = /** @type {any} */ ({})) {
  // Por la variable y no escrito: las apps empaquetan este archivo (vía core.js) sin
  // `@dotrino/vault` instalado; solo corre en el iframe o en Node (ver PILAR_VAULT en core.js).
  const { makeEphemeralKey, openSealed } = await import(/* @vite-ignore */ `${PILAR_VAULT}/sealed`)
  const { verifyResponder } = await import(/* @vite-ignore */ `${PILAR_VAULT}/drawer`)
  const eph = await makeEphemeralKey()
  const res = await vaultRpc({ master, proxy, device, cert, acta, onRevoked, timeoutMs, sendType: 'vault.secrets', okType: 'vault.secrets.result', data: { op: 'secrets', ns, ek: eph.ek, publicOnly: true } })
  const body = res?.body
  if (!body || body.op !== 'secrets.result' || body.ns !== ns) throw Object.assign(new Error('malformed drawer reply'), { code: 'drawer-malformed' })
  if (typeof body.ts !== 'number' || Math.abs(Date.now() - body.ts) > DRAWER_FRESH_MS) throw Object.assign(new Error('stale drawer reply'), { code: 'drawer-stale' })
  // Se abre ANTES de comprobar la firma: el sobre de fuera va a la efímera recién hecha, y
  // dentro viaja el acta con la que SÍ se comprueba. Nada se usa antes de verificar.
  const payload = await openSealed({ privateKey: eph.privateKey, enc: body.enc })
  await verifyResponder({
    body, seal: res.seal, acta: payload?.acta, masterPubkey: master,
    knownSeq: typeof acta?.seq === 'number' ? acta.seq : null,
    knownSealers: acta ? sealersOf(acta) : null
  })
  if (!payload?.sealed) throw Object.assign(new Error('the vault served the drawer without envelopes (it is too old)'), { code: 'drawer-unsealed' })
  return { sealed: payload.sealed, acta: payload.acta }
}

/**
 * Lista (solo lectura) los dispositivos enrolados en tu vault.
 * @param {PairingContext & { sinceSeq?: number }} args
 */
export async function requestDevices ({ master, to = null, timeoutMs, proxy, device, cert, acta = null, sinceSeq, onRevoked } = /** @type {any} */ ({})) {
  const data = typeof sinceSeq === 'number' ? { op: 'devices', sinceSeq } : { op: 'devices' }
  const res = await vaultRpc({ master, to, proxy, device, cert, acta, onRevoked, ...(timeoutMs ? { timeoutMs } : {}), sendType: 'vault.devices', okType: 'vault.devices.result', data })
  // `sealerChain`: [génesis, …cambios de sellador…, actual], lo que una firma de este aparato
  // tiene que llevar para que `verifySignedFor` la ate a la cuenta (vaultd ≥ 0.154.0).
  // `siblingCerts`: los papeles que emitieron las OTRAS bóvedas de la cuenta (vaultd ≥ 0.185.0).
  return { devices: res.devices || [], siblingCerts: res.siblingCerts || [], revoked: res.revoked || [], acta: res.acta || null, chain: res.chain || null, sealerChain: res.sealerChain || null }
}

/**
 * RENUEVA el cert de este dispositivo (requiere el cert aún VIGENTE y no revocado):
 * el vault firma uno fresco para la misma sub-clave y scope, sin QR ni aprobación.
 * @param {PairingContext} args
 * @returns {Promise<{ cert: any, acta: any }>}
 */
export async function requestRenew ({ master, proxy, device, cert, acta = null, onRevoked } = /** @type {any} */ ({})) {
  const res = await vaultRpc({ master, proxy, device, cert, acta, onRevoked, sendType: 'vault.renew', okType: 'vault.renewed', data: { op: 'renew' } })
  // EL ACTA VIAJA CON EL PAPEL y hay que dejarla pasar: quien lo recibe la necesita para
  // comprobar que lo firmó una SELLADORA de este perfil. Aquí se comparaba `cert.iss` con
  // la maestra y se tiraba el acta, así que arriba no había con qué juzgar y la renovación
  // fallaba con «the vault did not send its record» — con el papel correcto en la mano.
  //
  // Y se juzga AQUÍ, en el pilar: antes lo hacía cada cliente por su cuenta —uno comparando
  // el `profileId`, que con dos bóvedas no vale, y el navegador guardando el papel sin mirar
  // nada—. `master` es la bóveda a la que se le pidió.
  const chk = await checkVaultReply({ acta: res.acta, cert: res.cert, vault: master, sub: device.publickey })
  if (!chk.ok) throw new Error('invalid renewed cert: ' + chk.reason)
  return { cert: res.cert, acta: res.acta }
}

/**
 * Manda a la bóveda la RENUNCIA de este dispositivo para que la selle en el acta.
 *
 * Sin esto, renunciar solo valía en el propio aparato: la bóveda seguía teniendo escrito
 * que podía firmar, le seguía aceptando peticiones, y cualquiera que mirara el acta lo
 * seguía viendo como firmante. Una renuncia que no llega al acta no es oponible a nadie —
 * y en el caso que la justifica (te robaron el aparato) su registro local no vale nada,
 * porque lo borra quien lo tenga en la mano.
 *
 * El `record` va FIRMADO por el propio miembro y solo puede QUITAR, así que la bóveda no
 * necesita comprobar ningún certificado para honrarlo: le basta la firma.
 * @param {PairingContext & { record: any }} args
 * @returns {Promise<{ ok: boolean, seq: number | null }>}
 */
export async function requestRenounce ({ master, proxy, device, cert, acta = null, record, onRevoked } = /** @type {any} */ ({})) {
  const res = await vaultRpc({
    master, proxy, device, cert, acta, onRevoked,
    sendType: MSG.RENOUNCE, okType: MSG.RENOUNCE_RESULT, data: { op: 'renounce', record }
  })
  return { ok: !!res.ok, seq: res.seq ?? null }
}

/**
 * CONSOLA REMOTA (`dotrino-vault/docs/consola-remota.md`): administrar el perfil desde
 * este dispositivo, sin ir al PC. Requiere un cert con scope `vault:admin`, que **no se
 * recibe al emparejar** — se concede a mano en la bóveda.
 *
 * `op`: `pending` · `pair` · `approve` · `reject` · `revoke` · `audit`. Lo que NO existe
 * aquí es tan importante como lo que sí: cambiar permisos, traspasar el mando y los
 * secretos de servicios no se administran a distancia.
 *
 * El `nonce` de un solo uso va en cada petición porque `approve` y `revoke` cambian
 * estado, y para eso la ventana de frescura de ±5 min no alcanza.
 * @param {PairingContext & { op: string, nonce?: string } & Record<string, any>} args
 * @returns {Promise<any>}
 */
export async function requestAdmin ({ master, to = null, timeoutMs, proxy, device, cert, acta = null, op, onRevoked, nonce: dado, ...rest } = /** @type {any} */ ({})) {
  // EL NONCE SE PUEDE DAR, y hace falta para abrir la bóveda a distancia: ahí va también
  // DENTRO del sobre sellado, y quien lo sella tiene que conocerlo antes de llamar. Si se
  // generara siempre aquí, el de fuera y el de dentro no podrían coincidir — y el de
  // dentro es el que impide que un sobre capturado se reenvíe con un nonce nuevo.
  const nonce = typeof dado === 'string' && dado.length >= 16
    ? dado
    : [...crypto.getRandomValues(new Uint8Array(16))]
      .map((b) => b.toString(16).padStart(2, '0')).join('')
  const res = await vaultRpc({
    master, to, proxy, device, cert, acta, onRevoked, ...(timeoutMs ? { timeoutMs } : {}),
    sendType: MSG.ADMIN, okType: MSG.ADMIN_RESULT,
    data: { op, ...rest, nonce }
  })
  return res.result
}

/**
 * PEDIDOS DE APROBACIÓN (cajones con `approval`): `approvals` (listar) · `approve` ·
 * `deny`. Van por `vault.secrets`, firmados por un aparato cuyo cert lleve
 * `vault:approve` — que, como `admin`, no se recibe al emparejar: se concede a mano.
 * La bóveda contesta un cuerpo firmado por la maestra (`{ op, items | ok }`).
 * @param {PairingContext & { op: string, id?: string, notify?: boolean }} args
 * @returns {Promise<any>}
 */
export async function requestApproval ({ master, proxy, device, cert, acta = null, op, id, notify, onRevoked } = /** @type {any} */ ({})) {
  // `notify`: al pedir la lista, este aparato dice si le llegan los avisos. La bóveda lo
  // apunta y es lo que mira para saber si hay a quién pedirle permiso antes de actualizarse.
  // Solo va si quien llama lo SABE (true o false): no decir nada no cambia lo ya dicho.
  /** @type {Record<string, any>} */
  const data = id ? { op, id } : { op }
  if (op === 'approvals' && typeof notify === 'boolean') data.notify = notify
  const res = await vaultRpc({
    master, proxy, device, cert, acta, onRevoked,
    sendType: MSG.SECRETS, okType: MSG.SECRETS_RESULT,
    data
  })
  return res.body
}

/**
 * ¿Es AUTÉNTICO este `vault.admin.event` (entró o salió alguien del perfil)? Solo si va
 * firmado por la maestra PINEADA. Un aviso sin firma no se muestra: si no, cualquiera
 * podría llenar de alarmas falsas los dispositivos del usuario.
 * @param {{ body: any, signature: unknown, master: string }} args
 * @returns {Promise<boolean>}
 */
export async function isAuthenticAdminEvent ({ body, signature, master }) {
  if (!body || typeof body.ev !== 'string') return false
  return verifyDeviceSig({ publickey: master, data: body, signature })
}
