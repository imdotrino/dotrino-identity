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
export function hasNote (env) {
  return env?.notes !== undefined && env?.notes !== null && env?.notes !== ''
}

/**
 * El sobre con sus campos y ninguno más. Si traía nota, sin nota y sin firma.
 * @param {any} env
 * @returns {StoredRating}
 */
export function withoutNote (env) {
  /** @type {StoredRating} */
  const out = { subject: env.subject, rating: env.rating, notes: '', ratedBy: env.ratedBy, issuedAt: env.issuedAt }
  if (typeof env.signature === 'string' && !hasNote(env)) out.signature = env.signature
  return out
}

/**
 * Lo que se le puede dar a otra persona de una calificación guardada: firmado y sin nota, o nada.
 * @param {any} env
 * @returns {(StoredRating & { signature: string }) | null}
 */
export function shareable (env) {
  if (!env || typeof env !== 'object' || hasNote(env) || typeof env.signature !== 'string') return null
  return /** @type {StoredRating & { signature: string }} */ (withoutNote(env))
}

/**
 * Una ficha sin notas dentro de los sobres. Devuelve LA MISMA si no había ninguna.
 *
 * La nota del sobre gana a la de la ficha si es posterior (`notesAt`): así entra la que escriba
 * un aparato sin actualizar, y no vuelve una que ya cambiaste o borraste aquí.
 * @template {Record<string, any>} T
 * @param {T} rec
 * @returns {T}
 */
export function takeNotesOut (rec) {
  if (!rec || typeof rec !== 'object') return rec
  /** @type {Record<string, any>} */
  const patch = {}
  if (hasNote(rec.myRating)) {
    const { notes, issuedAt } = rec.myRating
    patch.myRating = withoutNote(rec.myRating)
    if (typeof notes === 'string' && (Number(issuedAt) || 0) > (Number(rec.notesAt) || 0)) {
      patch.notes = notes
      patch.notesAt = issuedAt
    }
  } else if (rec.notes !== undefined && !rec.notesAt && rec.myRating?.issuedAt) {
    // Hasta la 0.146.4 la nota solo cambiaba al calificar: esa es su fecha, también la de una
    // borrada. Sin ella, la nota vieja de otro aparato resucitaría la que quitaste aquí.
    patch.notesAt = rec.myRating.issuedAt
  }
  if (Array.isArray(rec.endorsements) && rec.endorsements.some(hasNote)) {
    patch.endorsements = rec.endorsements.map((/** @type {any} */ e) => (hasNote(e) ? withoutNote(e) : e))
  }
  return Object.keys(patch).length ? { ...rec, ...patch } : rec
}

/**
 * El libro entero. Devuelve EL MISMO si no había nada que sacar.
 * @template {Record<string, any>} T
 * @param {T} book
 * @returns {T}
 */
export function takeNotesOutOfBook (book) {
  /** @type {Record<string, any> | null} */
  let out = null
  for (const [pk, rec] of Object.entries(book || {})) {
    const clean = takeNotesOut(rec)
    if (clean !== rec) (out ||= { ...book })[pk] = clean
  }
  return /** @type {T} */ (out || book)
}

/**
 * Qué nota queda al fundir dos fichas ya limpias. Decide la fecha de la NOTA y no la de la ficha:
 * la ficha cambia con solo ver a la persona, y una nota vieja pisaría a la nueva.
 * @param {Record<string, any>} a  la de aquí
 * @param {Record<string, any>} b  la que llega
 * @param {boolean} bIsNewer  si la ficha `b` es posterior (decide solo entre notas sin fecha)
 * @returns {{ notes?: string, notesAt?: number }}
 */
export function newerNote (a, b, bIsNewer) {
  const at = Number(a.notesAt) || 0
  const bt = Number(b.notesAt) || 0
  const from = (bt > at || (!at && !bt && bIsNewer && b.notes !== undefined)) ? b : a
  return {
    ...(from.notes !== undefined ? { notes: from.notes } : {}),
    ...(from.notesAt !== undefined ? { notesAt: from.notesAt } : {})
  }
}
