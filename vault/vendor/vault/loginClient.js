/**
 * ENTRAR CON USUARIO Y CONTRASEÑA — EL LADO DEL QUE ENTRA.
 *
 * La otra mitad de `passwordLogins.js`: allí está la bóveda que atiende, aquí el equipo
 * prestado que llega sin ninguna llave y solo con una dirección escrita a mano. Diseño en
 * `dotrino-passmanager/docs/temporary-access.md` §3.2.
 *
 *     nombre@AB12-CD34-EF56 + contraseña
 *     lista el canal del código         ──►  las bóvedas de esa cuenta que estén encendidas
 *     OPAQUE (inicio)                  ◄──►  comprueba sin ver la contraseña
 *     abre el paquete de llaves        ◄──   { sid, blob, cert, iss, acta }
 *     desde aquí es un aparato del acta
 *
 * **Vive en el pilar y no en la página** porque lo van a hacer tres sitios distintos —la
 * pantalla de `profile.dotrino.com`, la extensión del gestor y cualquier app que ofrezca
 * entrar— y una dirección que se lea distinto, o una comprobación que uno se salte, no es
 * la misma puerta. Aquí no se abre ninguna conexión: el transporte se INYECTA, como en
 * `@dotrino/identity/session-flow`.
 *
 * NADA VIAJA EN CLARO (dueño, 2026-12-23): ni el usuario, ni de dónde se entra, ni el acta que
 * vuelve (`sealedTo`). Quien entra no tiene identidad, así que estrena una de un solo uso para
 * preguntarle a la bóveda quién es; lo que contesta va firmado, y a su llave se le sella.
 *
 * QUÉ SE COMPRUEBA, Y EN QUÉ ORDEN (importa):
 *
 *   1. **OPAQUE autentica a las DOS partes.** Una bóveda falsa no tiene tu registro, así
 *      que no puede armar una respuesta que cuadre: `loginFinish` revienta en ESTE lado y
 *      la contraseña no se le ha dicho a nadie. Por eso mandarle el primer mensaje a un
 *      desconocido del canal no cuenta nada — es el único orden posible, porque el canal
 *      solo da tokens y un token no dice de quién es.
 *   2. **El acta tiene que ser de la cuenta que escribiste**: `pubkeyId(acta.profileId)`
 *      empieza por el código de la dirección. Esto es lo que ata la respuesta a TU cuenta
 *      y no a otra bóveda que también sepa contestar.
 *   3. **El papel y el acta se sostienen entre sí** (`checkVaultReply`).
 *      Y la bóveda a la que se le selló todo está en esa acta: si el proxio dio otra llave por
 *      la suya, se ve aquí.
 *   4. **La llave que acaba de salir del paquete es la del papel**: se firma un reto y se
 *      verifica contra `cert.sub`. Sin esto, una bóveda podría devolver el paquete de otro.
 *
 * Si algo de eso falla, se PARA con un `code` propio. No hay repliegue: entrar «a medias»
 * en una cuenta es peor que no entrar.
 */
import { client as opaquePorDefecto } from '@dotrino/opaque'
import { pubkeyId, verifyDeviceSig, signWithDevice, makeDeviceKey } from '@dotrino/identity/capabilities'
import { checkVaultReply } from '@dotrino/identity/acta'
import { acceptReply } from '@dotrino/identity/vault-seal'
import { makeEncKeypair } from '@dotrino/proxy-client'
import { MSG } from './protocol.js'
import { accountCode, parseLoginAddress, vaultChannel, openDeviceKeys } from './passwordLogins.js'

/**
 * Un error con su `code`, que es lo que empareja quien llama (el texto puede cambiar).
 * @param {string} code
 * @param {string} message
 * @param {object} [extra]
 * @returns {Error & { code: string, waitMs?: number }}  `waitMs`: cuánto esperar antes de reintentar (`too-many-tries`)
 */
const err = (code, message, extra = {}) => Object.assign(new Error(message), { code, ...extra })

/** Cuánto se espera a que una bóveda conteste antes de probar con la siguiente. */
export const REPLY_TIMEOUT_MS = 15_000
/** Lo que se espera a una bóveda que se está despertando: arrancar en frío y conectarse. */
export const WAKE_WAIT_MS = 30_000

/**
 * Escucha UNA respuesta de un token concreto. El `off` se suelta siempre —también al
 * agotarse la espera—: un oyente que se queda pegado hace que el segundo intento vea la
 * respuesta del primero.
 */
function waitFor (transport, from, match, timeoutMs) {
  return new Promise((resolve, reject) => {
    let ready = false
    const fin = (fn, arg) => { if (!ready) { ready = true; clearTimeout(clock); remove(); fn(arg) } }
    const clock = setTimeout(() => fin(reject, err('no-answer', 'the vault did not answer in time: it may be off, or need an update')), timeoutMs)
    const listener = (who, payload, meta) => {
      if (from && who !== from) return
      if (!acceptReply({ meta, local: !!transport.local })) return
      const p = typeof payload === 'string' ? parseJson(payload) : payload
      if (p && match(p)) fin(resolve, p)
    }
    const off = transport.on('message', listener)
    const remove = () => {
      if (typeof off === 'function') return off()
      transport.off?.('message', listener)
    }
  })
}

/** Cada cuánto se vuelve a preguntar a un testigo que calla, dentro del mismo plazo total. */
const ASK_AGAIN_MS = 2_000

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * DE QUIÉN ES ESE TESTIGO Y A QUÉ SE LE SELLA, preguntando varias veces y no una.
 *
 * Un testigo del canal puede no contestar: el proxio todavía no ha procesado el cierre de una
 * sesión que se apagaba (la bóveda dormida, 2026-12-24), el saludo se perdió, o la bóveda se
 * anunció un instante antes que su llave de cifrado. Con una sola pregunta se esperaba el plazo
 * entero y se perdía el intento.
 *
 * `stillListed` dice si el testigo sigue en el canal: si ya no está, se para con `gone` para que
 * quien llama vuelva a listar (y despierte a la bóveda).
 */
async function peerOf (transport, token, timeoutMs, stillListed) {
  const until = Date.now() + timeoutMs
  let cause = null
  for (;;) {
    const asked = Date.now()
    const slice = Math.min(ASK_AGAIN_MS, until - asked)
    const pub = await transport.whoIs(token, slice)
    if (pub) {
      try { return { pub, peerEncPub: await transport.encPubOf(pub) } } catch (e) {
        if (e?.code !== 'no-encpub') throw e
        cause = e
      }
    }
    if (stillListed && !(await stillListed())) throw err('no-answer', 'that vault left before answering', { gone: true })
    await sleep(Math.max(0, asked + slice - Date.now()))
    if (Date.now() >= until) throw cause || err('no-answer', 'the vault did not say who it is in time')
  }
}

/**
 * EL CANAL SELLADO CON ESA BÓVEDA. El canal de la cuenta solo da tokens: se le pregunta al token de
 * quién es (el saludo del pilar, firmado) y se sella a la llave de cifrado que esa identidad
 * anunció. Lo que conteste vuelve sellado a `rek`, una llave que solo vive lo que dura esto.
 *
 * Para preguntar hay que identificarse, y quien entra no tiene con qué: se estrena una llave que no
 * se guarda ni se vuelve a usar. Si el transporte ya va identificado, no se toca.
 * @returns {Promise<{ pub: string, rek: string, send: (obj: object) => Promise<any>, close: () => void }>}
 */
async function sealedTo (transport, token, timeoutMs, stillListed = null) {
  if (!transport.myPublickey) {
    const once = await makeDeviceKey()
    await transport.identifyAs({ publickey: once.publickey, sign: (data) => signWithDevice({ privateJwk: once.privateJwk, data }) })
  }
  const { pub, peerEncPub } = await peerOf(transport, token, timeoutMs, stillListed)
  const rk = await makeEncKeypair()
  const close = transport.openWith(rk.privateKey)
  return { pub, rek: rk.encPub, close, send: (obj) => transport.sendSealedTo(token, obj, { peerEncPub, pilar: true }) }
}

const parseJson = (s) => { try { return JSON.parse(s) } catch (_) { return null } }

/**
 * ENTRAR. Devuelve el aparato entero —sus llaves privadas, su papel y el acta— para que
 * quien llama decida dónde vive eso: en el navegador lo adopta `@dotrino/identity` como una
 * cuenta más; en la extensión, su propio almacén.
 *
 * `transport`, `address` y `password` hacen falta: sin cualquiera de ellos, lanza.
 *
 * @param {object} [opts]
 * @param {import('@dotrino/proxy-client').WebSocketProxyClient} [opts.transport]  cliente de
 *   `@dotrino/proxy-client` (≥ 0.85.0) ya conectado. NO hace falta identificarse: quien entra
 *   todavía no tiene con qué (`sealedTo` estrena una llave de un solo uso).
 * @param {string} [opts.address]  `nombre@AB12-CD34-EF56`, tal como lo teclea una persona.
 * @param {string} [opts.password]
 * @param {string} [opts.label]    de dónde se entra («el cyber de la esquina»): es lo que
 *   el dueño va a leer en su consola para decidir si cerrarlo.
 * @param {object} [opts.opaque]   el OPAQUE a usar. Por defecto el de casa, que va en este
 *   mismo hilo. Se inyecta porque en una EXTENSIÓN el WASM vive en una página sandbox, al
 *   otro lado de un `postMessage`, y entonces sus métodos devuelven promesas — igual que en
 *   `createLoginDesk`, y por el mismo motivo. Aquí se espera siempre: esperar a algo que no
 *   es una promesa no cuesta nada, y dos firmas serían dos clientes.
 * @param {number} [opts.timeoutMs]  cuánto se espera cada respuesta de la bóveda
 * @returns {Promise<{user:string,address:string,code:string,sid:string,cert:object,
 *   iss:string,acta:object,vaultToken:string,publickey:string,encPublickey:(string|null),
 *   keys:{sign:object,enc:(object|null)}}>}
 */
export async function loginWithPassword ({ transport, address, password, label = '', timeoutMs = REPLY_TIMEOUT_MS, opaque = opaquePorDefecto } = {}) {
  if (!transport || typeof transport.on !== 'function' || typeof transport.send !== 'function') {
    throw err('no-transport', 'loginWithPassword: a connected transport is required')
  }
  if (typeof password !== 'string' || !password) throw err('no-password', 'loginWithPassword: password required')
  const { user, code, address: dir } = parseLoginAddress(address)

  const channel = vaultChannel(code)
  // UNA BÓVEDA QUE DUERME (la de una Lambda): el proxio la está despertando y lo dice. Se
  // espera a que se anuncie en vez de contestar que esa cuenta no existe.
  const until = Date.now() + WAKE_WAIT_MS
  const awake = async () => {
    let found = await transport.list(channel)
    while (!found.length && found.waking && Date.now() < until) {
      await sleep(2000)
      found = await transport.list(channel)
    }
    return found
  }
  let tokens = await awake()
  if (!tokens.length) {
    throw err('no-vault', 'no vault is answering for that address right now: turn yours on, or check the address')
  }

  // De una en una, y parando en cuanto la contraseña resulte estar mal: cada intento GASTA
  // uno del freno en la bóveda que lo atiende (`passwordLogins.js`), así que repartir el
  // mismo error entre las réplicas solo sirve para bloquearse en todas a la vez.
  let last = null
  const tried = new Set()
  for (let token = tokens[0]; token; token = tokens.find((t) => !tried.has(t))) {
    tried.add(token)
    const stillListed = async () => (await transport.list(channel)).includes(token)
    try {
      return await oneAttempt({ transport, token, stillListed, user, code, dir, password, label, timeoutMs, opaque })
    } catch (e) {
      // Se para: son cosas del que entra, y probar con otra bóveda no las arregla.
      if (e?.code === 'login-failed' || e?.code === 'too-many-tries' || e?.code === 'wrong-account' ||
          e?.code === 'bad-blob' || e?.code === 'bad-keys' || e?.code === 'bad-reply') throw e
      last = e   // «esa no atiende inicios de sesión», «no contestó»: quizá la siguiente sí
      // Se fue del canal: se vuelve a listar, que es además lo que despierta a una dormida.
      if (e?.gone) tokens = await awake()
    }
  }
  throw last || err('no-vault', 'none of the vaults on that address could let you in')
}

async function oneAttempt (args) {
  const vault = await sealedTo(args.transport, args.token, args.timeoutMs, args.stillListed)
  try { return await attempt({ ...args, vault }) } finally { vault.close() }
}

async function attempt ({ transport, token, vault, user, code, dir, password, label, timeoutMs, opaque }) {
  const start = await opaque.loginStart({ password })
  const answer = waitFor(transport, token, (p) => p.type === MSG.LOGIN_RESPONSE || p.type === MSG.ERROR, timeoutMs)
  const r1 = await sendAndWait(vault, { type: MSG.LOGIN_START, user, request: start.request, rek: vault.rek }, answer)
  if (r1.type === MSG.ERROR) throw back(r1)

  let fin
  try {
    fin = await opaque.loginFinish({ state: start.state, response: r1.response, password })
  } catch (_) {
    // OPAQUE comprueba a las dos partes: aquí se sabe que el otro lado NO conoce el
    // registro de este usuario. Contraseña equivocada, usuario que no existe o una bóveda
    // que no es la tuya — y son el mismo error a propósito, porque distinguirlos diría
    // desde fuera qué usuarios hay.
    throw err('login-failed', 'wrong address or password')
  }

  const entered = waitFor(transport, token, (p) => p.type === MSG.LOGIN_OK || p.type === MSG.ERROR, timeoutMs)
  const ok = await sendAndWait(vault, { type: MSG.LOGIN_FINISH, lid: r1.lid, finalization: fin.finalization, label, rek: vault.rek }, entered)
  if (ok.type === MSG.ERROR) throw back(ok)

  const acta = ok.acta
  const cert = ok.cert
  if (!acta || !cert?.sub) throw err('bad-reply', 'the vault let you in without saying which account this is')

  // 2. ¿ES LA CUENTA QUE ESCRIBISTE? Es la única comprobación que ata todo esto a lo que la
  //    persona tecleó: el canal no prueba nada y el acta viene de quien contesta.
  if (accountCode((await pubkeyId(acta.profileId)).slice(0, 16)) !== code) {
    throw err('wrong-account', 'that vault serves a different account than the address says')
  }
  if (!(acta.members || []).some((m) => m?.pub === vault.pub)) {
    throw err('wrong-account', 'whoever answered is not a vault of that account')
  }
  // 3. El papel lo firmó esa bóveda, esa bóveda puede sellar esta acta, y el papel vale
  //    según ella. Una sola llamada, la misma que usa el enrolamiento.
  const v = await checkVaultReply({ acta, cert, vault: ok.iss, sub: cert.sub })
  if (v.ok === false) throw err('bad-reply', 'the vault reply does not hold together: ' + v.reason)

  const keys = await openDeviceKeys(fin.exportKey, ok.blob)   // `bad-blob` si no es el paquete
  if (!keys?.sign) throw err('bad-blob', 'the key package does not carry a signing key')

  // 4. La llave que salió del paquete tiene que SER la del papel. Se prueba firmando.
  const challenge = { op: 'login.proof', sub: cert.sub, sid: ok.sid, ts: Date.now() }
  const { signature } = await signWithDevice({ privateJwk: keys.sign, data: challenge })
  if (!(await verifyDeviceSig({ publickey: cert.sub, data: challenge, signature }))) {
    throw err('bad-keys', 'the keys in the package are not the ones this certificate is for')
  }

  const member = (acta.members || []).find((m) => m?.pub === cert.sub)
  if (!member) throw err('bad-reply', 'that certificate names a key the account record does not list')

  return {
    user,
    address: dir,
    code,
    sid: ok.sid,
    cert,
    iss: ok.iss,
    acta,
    vaultToken: token,
    publickey: cert.sub,
    // La pública de CIFRADO la dice el acta, no el paquete: es lo que los demás miran para
    // envolverle un secreto a este aparato, y tiene que ser la misma que ellos ven.
    encPublickey: member.encPub || null,
    caps: [...(member.caps || [])],
    keys: { sign: keys.sign, enc: keys.enc || null }
  }
}

/** Manda y espera. Se escucha ANTES de mandar, y si no salió se dice eso y no «no contestó». */
async function sendAndWait (vault, obj, answer) {
  answer.catch(() => {})
  await vault.send(obj)
  return answer
}

/** Un error de la bóveda con su `code` intacto: `too-many-tries` se arregla esperando. */
function back (p) {
  const code = p.code || 'login-error'
  const e = err(code, p.error || 'the vault refused the login')
  if (typeof p.waitMs === 'number') e.waitMs = p.waitMs
  return e
}

/**
 * SALIR. Va firmado con la llave que acabas de abrir —cerrar el inicio de sesión de otro
 * sería echarlo de su cuenta— y es lo que suelta la plaza en la bóveda; lo que se borre en
 * este navegador es cosa de quien llama.
 *
 * Es «mejor esfuerzo» a propósito: si la bóveda está apagada, salir de este equipo no puede
 * quedarse bloqueado esperándola. La sesión sigue abierta allí hasta que se cierre desde la
 * consola, y eso ya está dicho en el diseño (§3.2).
 *
 * `transport`, `token`, `user`, `sid` y `publickey` hacen falta, y con qué firmar: la llave
 * (`privateJwk`/`privateKey`) o `sign(data)`. Sin ellos, lanza.
 *
 * @param {object} [opts]
 * @param {import('@dotrino/proxy-client').WebSocketProxyClient} [opts.transport]
 * @param {string} [opts.token]  el de la bóveda que te dejó entrar (`vaultToken`)
 * @param {string} [opts.user]
 * @param {string} [opts.sid]
 * @param {string} [opts.publickey]  la llave del aparato
 * @param {JsonWebKey} [opts.privateJwk]
 * @param {CryptoKey} [opts.privateKey]
 * @param {(data: object) => Promise<string | { signature: string }>} [opts.sign]  quien tiene la llave firma por ti
 * @param {number} [opts.timeoutMs]
 * @returns {Promise<{ ok: boolean, reason?: string }>}
 */
export async function closeLogin ({ transport, token, user, sid, publickey, privateJwk, privateKey, sign, timeoutMs = REPLY_TIMEOUT_MS } = {}) {
  if (!transport || typeof transport.send !== 'function') throw err('no-transport', 'closeLogin: transport required')
  if (!token || !user || !sid || !publickey) throw err('bad-input', 'closeLogin: token, user, sid and publickey are required')
  // CON LA LLAVE O CON QUIEN LA TIENE. `sign(data)` es lo normal en el ecosistema —el
  // transporte se identifica con `identity.signData` y no con una llave suelta— y aquí hace
  // falta de verdad: en una extensión la llave vive en el service worker y quien tiene el
  // socket es la página, así que o se firma a distancia o la llave privada tendría que
  // cruzar para nada. Sin ninguna de las dos no se firma, y salir no se puede fingir.
  //
  // Se comprueba ANTES de firmar: sin nada con qué hacerlo, WebCrypto revienta con un error
  // suyo que no dice qué falta («code: 0»), y el de arriba es el que se puede buscar.
  if (typeof sign !== 'function' && !privateJwk && !privateKey) {
    throw err('no-signature', 'closeLogin: give it the device key (privateJwk/privateKey) or a sign(data)')
  }
  /** @type {Awaited<ReturnType<typeof sealedTo>>} */
  let vault
  try { vault = await sealedTo(transport, token, timeoutMs) } catch (e) { return { ok: false, reason: e?.code || 'no-answer' } }
  try { return await sayGoodbye() } finally { vault.close() }

  async function sayGoodbye () {
    const data = { op: 'login.close', publickey, user, sid, ts: Date.now(), rek: vault.rek }
    const signed = typeof sign === 'function'
      ? await sign(data)
      : await signWithDevice({ privateJwk, privateKey, publickey, data })
    const signature = typeof signed === 'string' ? signed : signed?.signature
    if (typeof signature !== 'string') throw err('no-signature', 'closeLogin: sign(data) returned no signature')
    try {
      const answer = waitFor(transport, token, (p) => p.type === MSG.LOGIN_CLOSED || p.type === MSG.ERROR, timeoutMs)
      const r = await sendAndWait(vault, { type: MSG.LOGIN_CLOSE, data, signature }, answer)
      if (r.type === MSG.ERROR) return { ok: false, reason: r.code || 'login-error' }
      return { ok: !!r.ok }
    } catch (e) {
      return { ok: false, reason: e?.code || 'no-answer' }
    }
  }
}

export default { loginWithPassword, closeLogin, REPLY_TIMEOUT_MS }
