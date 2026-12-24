/**
 * sealedChannels.js — LA RESPUESTA A UNA PETICIÓN SELLADA VUELVE SELLADA (`docs/sealed-requests.md`).
 *
 * El aparato mete en su petición una llave de un solo uso (`rek`), y a esa llave se le sella todo
 * lo que se le conteste a ESA petición. Se hace con un canal más de `channels` —como el socket
 * local—, así que ningún mostrador tiene que saber nada: contesta a `from` como siempre y el canal
 * sella. El canal es por conexión Y llave: dos peticiones por la misma conexión con llaves
 * distintas no se pisan, y un tercero que escriba «desde» ese token con otra llave se lleva su
 * propio canal, no el del aparato.
 *
 * Viven lo que puede tardar la respuesta más lenta (un pedido que espera al teléfono) y se podan
 * por antigüedad y por cantidad. Lo usan el núcleo (`core/vault.js`) y la bóveda del navegador
 * (`index.js`).
 */
const TTL_MS = 24 * 60 * 60 * 1000
const MAX = 5000

/**
 * @param {object} opts
 * @param {{ sendSealedTo: (token: any, obj: any, o: any) => Promise<any> }} opts.client
 * @param {Map<string, (obj: any) => void>} [opts.channels]  dónde se apuntan (el núcleo trae el suyo)
 * @param {number} [opts.max]
 * @param {(...a: any[]) => void} [opts.log]
 */
export function createSealedChannels ({ client, channels = new Map(), max = MAX, log = () => {} }) {
  /** @type {Map<string, number>} */
  const openedAt = new Map()
  return {
    channels,
    /** El canal de esta conexión para esta llave: se contesta a lo que devuelve, no al token. */
    open (/** @type {string} */ token, /** @type {string} */ rek) {
      const id = `sealed:${token}:${rek}`
      const now = Date.now()
      if (!channels.has(id)) {
        for (const [k, t] of openedAt) {
          if (now - t < TTL_MS && openedAt.size < max) break
          openedAt.delete(k); channels.delete(k)
        }
        // EN ORDEN: sellar es asíncrono, y dos respuestas seguidas podían adelantarse una a la
        // otra. El orden importa (el aviso firmado de expulsión va ANTES del «no», porque el
        // aparato deja de escuchar al recibir el «no»), así que salen en fila.
        let tail = Promise.resolve()
        channels.set(id, (obj) => {
          tail = tail.then(() => client.sendSealedTo(token, obj, { peerEncPub: rek, pilar: true }))
            .catch((e) => log(`[vault] could not send a sealed reply (${e.code || 'error'}): ${e.message}`))
        })
      }
      openedAt.delete(id)
      openedAt.set(id, now)
      return id
    }
  }
}
