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
 * `pubkeyId` de `keyid.js` (SHA-256 del JWK canónico) cortado a 16.
 *
 * IMPORT ESTÁTICO, y no es estética: un service worker (la extensión de contraseñas) no
 * admite `import()` dinámico. Con `await import('./capabilities.js')` aquí, cada envoltura
 * fallaba dentro del `catch` de `encryptFor` y el sobre salía SIN destinatarios: la bóveda
 * lo recibía, «no es para mí», y la extensión veía silencio (0.140.0, arreglado en 0.140.1).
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
