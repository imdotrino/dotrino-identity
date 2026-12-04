/**
 * e2e.js — EL SOBRE DE PERSONA A PERSONA (v2), como funciones puras.
 *
 * Es el sobre que arma `identity.encrypt` y abre `identity.decrypt`: una clave AES nueva por
 * mensaje, envuelta para cada destinatario con ECDH entre la llave de cifrado de QUIEN MANDA y
 * la del destinatario. Por eso prueba de quién viene: solo lo pudo armar quien tiene la privada
 * de esa llave (el puente `identitySealing` de `@dotrino/proxy-client` la entrega como
 * `senderEncPub`).
 *
 * Vivía solo dentro del núcleo, atado a SU par de llaves. Sale aquí para que un aparato
 * headless que tiene su propia llave de cifrado (un agente de `@dotrino/remote-agent`) arme y
 * abra el MISMO sobre que una app del navegador, sin una segunda copia de la cripto. El núcleo
 * usa estas mismas funciones.
 *
 * No hay cripto nueva: ECDH P-256 + AES-GCM, como siempre.
 */
/** @param {ArrayBuffer | ArrayLike<number>} buf @returns {string} */
export function bufToBase64(buf: ArrayBuffer | ArrayLike<number>): string;
/** @param {string} b64 @returns {ArrayBuffer} */
export function base64ToBuf(b64: string): ArrayBuffer;
/** @param {string | JsonWebKey} jwkStr @returns {Promise<CryptoKey>} */
export function importPeerEncPubkey(jwkStr: string | JsonWebKey): Promise<CryptoKey>;
/**
 * La clave AES compartida entre mi privada y la pública del otro.
 * @param {any} myPriv  CryptoKey ECDH, o el asa de una llave del chip (`external`)
 * @param {CryptoKey} peerPub
 * @returns {Promise<CryptoKey>}
 */
export function deriveSharedAesKey(myPriv: any, peerPub: CryptoKey): Promise<CryptoKey>;
/**
 * Id estable y corto de una llave de cifrado: con esto se indexan las envolturas. Es el
 * `pubkeyId` de `capabilities.js` (SHA-256 del JWK canónico) cortado a 16.
 * @param {string} encPub
 * @returns {Promise<string>}
 */
export function encKeyId(encPub: string): Promise<string>;
/**
 * @typedef {{ v: 2, iv: string, ct: string, wrap: Record<string, { iv: string, ct: string }> }} E2eEnvelope
 */
/**
 * Cifra `plaintext` para cada llave de `encPubs`, con MI privada de cifrado.
 *
 * Un destinatario cuya llave no se puede importar se OMITE y no aparece en `wrap`: quien llama
 * mira si quedó alguien (`identitySealing` lo hace), porque un sobre sin envolturas está cifrado
 * de verdad y no lo abre nadie.
 *
 * @param {{ myEncPrivateKey: any, encPubs: Iterable<string>, plaintext: string }} args
 * @returns {Promise<E2eEnvelope>}
 */
export function encryptFor({ myEncPrivateKey, encPubs, plaintext }: {
    myEncPrivateKey: any;
    encPubs: Iterable<string>;
    plaintext: string;
}): Promise<E2eEnvelope>;
/**
 * Abre un sobre que me mandó `senderEncPub`. Busca MI envoltura por el id de mi llave (v2);
 * `myToken` solo por los sobres v1, que se indexaban por la conexión.
 *
 * Lanza si no soy destinatario o si no lo selló esa llave (AES-GCM no autentica con otra).
 *
 * @param {{ myEncPrivateKey: any, myEncPub: string, senderEncPub: string, envelope: any, myToken?: string | null }} args
 * @returns {Promise<string>}
 */
export function decryptFrom({ myEncPrivateKey, myEncPub, senderEncPub, envelope, myToken }: {
    myEncPrivateKey: any;
    myEncPub: string;
    senderEncPub: string;
    envelope: any;
    myToken?: string | null;
}): Promise<string>;
/**
 * UNA IDENTIDAD DE CIFRADO desde un par de llaves suelto, con el dialecto del núcleo
 * (`encryptionPubkey()`, `encrypt(destinatarios, texto)`, `decrypt(remitente, sobre)` →
 * cadena). Es lo que `identitySealing` de `@dotrino/proxy-client` acepta, así que un aparato
 * headless sella con el mismo sobre que una app del navegador:
 *
 *   identitySealing(keyIdentity({ encPub, privateKey }), { app: 'messenger' })
 *
 * No expande destinatarios por su tarjeta de perfil (no tiene libreta): cifra a las llaves que
 * se le dan.
 *
 * @param {{ encPub: string, privateKey: any }} keys
 */
export function keyIdentity({ encPub, privateKey }: {
    encPub: string;
    privateKey: any;
}): {
    encryptionPubkey: () => string;
    /** @param {Array<{ encryptionPubkey?: string }>} recipients @param {string} plaintext */
    encrypt: (recipients: Array<{
        encryptionPubkey?: string;
    }>, plaintext: string) => Promise<E2eEnvelope>;
    /** @param {string} senderEncPub @param {any} envelope */
    decrypt: (senderEncPub: string, envelope: any) => Promise<string>;
};
export type E2eEnvelope = {
    v: 2;
    iv: string;
    ct: string;
    wrap: Record<string, {
        iv: string;
        ct: string;
    }>;
};
