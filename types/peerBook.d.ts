/**
 * Lo que cambió de `base` a `next`. `forget`: lo que falta en `next` se borra; sin él, se deja.
 * @param {PeerBook} base @param {PeerBook} next @param {{ forget: boolean }} opts
 * @returns {BookChanges}
 */
export function diffBooks(base: PeerBook, next: PeerBook, { forget }: {
    forget: boolean;
}): BookChanges;
/**
 * La libreta con los cambios puestos, en una copia.
 * @param {PeerBook} book @param {BookChanges[]} list
 * @returns {PeerBook}
 */
export function applyChanges(book: PeerBook, list: BookChanges[]): PeerBook;
/**
 * Lo guardado con los cambios de aquí. Lo guardado puede venir de un iframe anterior, que mete la
 * nota privada en la calificación: se saca antes de nada (`privateNotes.js`).
 * @param {any} stored @param {BookChanges[]} list
 * @returns {{ book: PeerBook, dirty: boolean }}  `dirty`: hay que escribirlo
 */
export function updateStored(stored: any, list: BookChanges[]): {
    book: PeerBook;
    dirty: boolean;
};
export function patchOf(publickey: string, patch: Record<string, any>): BookChanges;
export type PeerBook = import("./peerStore.js").PeerBook;
export type PeerRecord = import("./peerStore.js").PeerRecord;
export type RecordChange = {
    set: Record<string, any>;
    unset?: string[];
    was?: Record<string, any>;
    known?: boolean;
};
/**
 * Pubkey → lo que cambia de su ficha; `null` la borra.
 */
export type BookChanges = Map<string, RecordChange | null>;
