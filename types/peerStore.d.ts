/** @param {PeerBackend | null | undefined} b */
export function useBackend(b: PeerBackend | null | undefined): void;
/**
 * Registra el callback que marca el estado como "sucio" para el sync.
 * @param {(() => void) | null} fn
 */
export function onDirty(fn: (() => void) | null): void;
/**
 * Multi-perfil: namespacea el peer book por perfil. El core lo llama antes de initPeerStorage.
 * @param {string | null | undefined} pid
 * @param {{ volatile?: boolean }} [opts]
 */
export function setProfile(pid: string | null | undefined, { volatile: esVolatil }?: {
    volatile?: boolean;
}): void;
/**
 * Migración: copia el peer book VIEJO (pre-multi-perfil, sin namespace) al perfil `pid`.
 * @param {string} pid
 */
export function adoptLegacy(pid: string): Promise<void>;
/** @returns {Promise<PeerBook>} */
export function initPeerStorage(): Promise<PeerBook>;
/** Trae a la vista lo que hayan guardado las demás pestañas. @returns {Promise<void>} */
export function refreshPeers(): Promise<void>;
/**
 * Promesa que resuelve cuando se completaron los write-through pendientes (tests).
 * @returns {Promise<void>}
 */
export function flushPeers(): Promise<void>;
/** @returns {PeerBook} */
export function loadPeers(): PeerBook;
/**
 * La libreta de `loadPeers()` con lo que se le cambió, sin esperas en medio: lo que falte, se borra.
 * @param {PeerBook} peers
 */
export function savePeers(peers: PeerBook): void;
/**
 * Escritura directa (merge del sync): persiste sin marcar dirty. Fundir tarda, y entretanto la
 * libreta pudo cambiar: `from` es la copia de la que se partió, y solo se aplica lo que cambió
 * respecto de ella. Nunca borra a nadie.
 * @param {PeerBook} peers
 * @param {PeerBook} [from]
 */
export function setPeersDirect(peers: PeerBook, from?: PeerBook): void;
/**
 * @param {string} publickey
 * @param {Record<string, any>} patch
 * @returns {PeerRecord}
 */
export function upsertPeer(publickey: string, patch: Record<string, any>): PeerRecord;
export function _resetForTest(): void;
export const PEERS_STORAGE: "dotrino.identity.peers";
/**
 * La ficha de un contacto: `publickey` y lo que sus pantallas apunten (apodo, avatar, fechas).
 */
export type PeerRecord = {
    publickey: string;
    firstSeen?: number;
    lastSeen?: number;
    changedAt?: number;
} & Record<string, any>;
/**
 * El libro de contactos: pubkey → ficha.
 */
export type PeerBook = Record<string, PeerRecord>;
/**
 * Dónde guarda la app el libro (el almacén de la app nativa).
 */
export type PeerBackend = {
    get(key: string): Promise<any>;
    put(key: string, val: any): Promise<void>;
};
export type BookChanges = import("./peerBook.js").BookChanges;
