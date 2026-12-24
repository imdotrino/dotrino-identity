/**
 * Las llaves de comunicación de las bóvedas de la cuenta, según el acta.
 * @param {import('./acta.js').MaybeActa} acta
 * @returns {string[]}
 */
export function vaultKeysOf(acta: import("./acta.js").MaybeActa): string[];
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
export function latestActa(client: any, acta: import("./acta.js").MaybeActa): Promise<import("./acta.js").MaybeActa>;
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
export function sendToVault(client: any, { dest, to, acta, payload, quiet }: {
    dest: string;
    to?: string | null;
    acta?: import("./acta.js").MaybeActa;
    payload: object;
    quiet?: boolean;
}): Promise<{
    sealed: number;
    why?: string;
}>;
/**
 * ¿Se acepta esta respuesta? Sellada, siempre. Por el socket de esta máquina, siempre. En claro,
 * nunca: `false` es ignorarla.
 * @param {{ meta?: { sealed?: boolean } | null, local?: boolean }} args
 * @returns {boolean}
 */
export function acceptReply({ meta, local }: {
    meta?: {
        sealed?: boolean;
    } | null;
    local?: boolean;
}): boolean;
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
export function greetVault(client: any, qr: {
    sn: string;
    conn?: string;
    iss?: string;
    proxy?: string;
    acct?: string;
    m?: any;
}, { timeoutMs }?: {
    timeoutMs?: number;
}): Promise<{
    iss: string;
    proxy: string | undefined;
    acct: string;
    m: any;
    rek: string;
    send: (payload: object) => Promise<void>;
    close: () => void;
}>;
export { VAULT_CN };
import { VAULT_CN } from './acta.js';
