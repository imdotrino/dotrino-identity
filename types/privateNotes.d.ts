/**
 * LA NOTA PRIVADA NO VIAJA DENTRO DE LA CALIFICACIÓN (2026-12-24).
 *
 * La tarjeta dice «Notas privadas (solo para ti)», y hasta la 0.146.4 la nota iba DENTRO del
 * sobre firmado `myRating`, que las apps entregan entero a quien pregunta (`RATING_QUERY`). Quien
 * lo recibía guardaba la nota en `endorsements` y la reenviaba.
 *
 * La regla: **el libro nunca guarda un sobre con nota**. Se aplica al abrir el libro y a todo lo
 * que entra en él (otro aparato, Drive, un respaldo, la opinión de otra persona):
 *   · la nota MÍA pasa a mi ficha (`notes`, con su fecha `notesAt`), y el sobre queda sin nota y
 *     SIN FIRMA, porque la firma cubría la nota. El núcleo lo vuelve a firmar en cuanto puede;
 *     mientras tanto no se entrega a nadie.
 *   · la nota de OTRO se tira. De su opinión queda el número, que ya se comprobó al recibirla y
 *     sigue contando para mí; sin firma no se reenvía.
 *
 * Lo firmado lleva `notes: ''`: es lo mismo que firmaba una calificación sin nota, y lo que los
 * clientes ya publicados ponen cuando falta.
 */
/**
 * Una calificación guardada. Sin `signature` es una a la que se le quitó la nota: vale aquí, no
 * se puede enseñar a nadie.
 * @typedef {{ subject: string, rating: number, notes: string, ratedBy: string, issuedAt: number, signature?: string }} StoredRating
 */
/**
 * ¿Trae algo donde va la nota? También lo que no es texto: la firma lo daba por vacío, así que
 * por ahí se podía colar cualquier cosa.
 * @param {any} env
 * @returns {boolean}
 */
export function hasNote(env: any): boolean;
/**
 * El sobre con sus campos y ninguno más. Si traía nota, sin nota y sin firma.
 * @param {any} env
 * @returns {StoredRating}
 */
export function withoutNote(env: any): StoredRating;
/**
 * Lo que se le puede dar a otra persona de una calificación guardada: firmado y sin nota, o nada.
 * @param {any} env
 * @returns {(StoredRating & { signature: string }) | null}
 */
export function shareable(env: any): (StoredRating & {
    signature: string;
}) | null;
/**
 * Una ficha sin notas dentro de los sobres. Devuelve LA MISMA si no había ninguna.
 *
 * La nota del sobre gana a la de la ficha si es posterior (`notesAt`): así entra la que escriba
 * un aparato sin actualizar, y no vuelve una que ya cambiaste o borraste aquí.
 * @template {Record<string, any>} T
 * @param {T} rec
 * @returns {T}
 */
export function takeNotesOut<T extends Record<string, any>>(rec: T): T;
/**
 * El libro entero. Devuelve EL MISMO si no había nada que sacar.
 * @template {Record<string, any>} T
 * @param {T} book
 * @returns {T}
 */
export function takeNotesOutOfBook<T extends Record<string, any>>(book: T): T;
/**
 * Qué nota queda al fundir dos fichas ya limpias. Decide la fecha de la NOTA y no la de la ficha:
 * la ficha cambia con solo ver a la persona, y una nota vieja pisaría a la nueva.
 * @param {Record<string, any>} a  la de aquí
 * @param {Record<string, any>} b  la que llega
 * @param {boolean} bIsNewer  si la ficha `b` es posterior (decide solo entre notas sin fecha)
 * @returns {{ notes?: string, notesAt?: number }}
 */
export function newerNote(a: Record<string, any>, b: Record<string, any>, bIsNewer: boolean): {
    notes?: string;
    notesAt?: number;
};
/**
 * Una calificación guardada. Sin `signature` es una a la que se le quitó la nota: vale aquí, no
 * se puede enseñar a nadie.
 */
export type StoredRating = {
    subject: string;
    rating: number;
    notes: string;
    ratedBy: string;
    issuedAt: number;
    signature?: string;
};
