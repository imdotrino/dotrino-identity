/**
 * LA LIBRETA SE GUARDA POR CAMBIOS, NO ENTERA (2026-12-25).
 *
 * Cada app abre su propio iframe de identidad y todos comparten el mismo almacén. Hasta la 0.147.0
 * cada uno escribía SU copia de la libreta: con el messenger abierto, lo que otra app añadía
 * desaparecía en cuanto el messenger apuntaba algo. Ahora se lee lo que hay guardado, se le aplica
 * solo lo que cambió esta pestaña y se escribe, todo en la misma operación (`peerStore.js` en el
 * navegador, `src/node.js` en Node).
 *
 * Hay dos clases de cambio:
 *   · el que se pide a propósito (`patchOf`: añadir, bloquear, calificar): manda, se escribe;
 *   · el que sale de comparar dos copias (`diffBooks`): lleva cómo estaba cada campo antes (`was`).
 *     Si otro lo cambió entretanto, no se pisa: se queda el más nuevo, o se juntan los dos.
 *
 * Las fichas NO SE MODIFICAN EN SU SITIO: se sustituyen. Si no, no hay con qué comparar.
 */

import { takeNotesOutOfBook } from './privateNotes.js'

/** @typedef {import('./peerStore.js').PeerBook} PeerBook */
/** @typedef {import('./peerStore.js').PeerRecord} PeerRecord */
/** @typedef {{ set: Record<string, any>, unset?: string[], was?: Record<string, any>, known?: boolean }} RecordChange */
/** Pubkey → lo que cambia de su ficha; `null` la borra. @typedef {Map<string, RecordChange | null>} BookChanges */

/** Campos que van juntos: gana entera la pareja con la fecha más nueva. */
const PAIRS = [
  { fields: ['myRating', 'rating'], at: (/** @type {any} */ r) => Number(r.myRating?.issuedAt) || 0 },
  { fields: ['notes', 'notesAt'], at: (/** @type {any} */ r) => Number(r.notesAt) || 0 }
]

/** @param {any} a @param {any} b */
const same = (a, b) => a === b || JSON.stringify(a) === JSON.stringify(b)

/** @param {any[]} a @param {any[]} b  las opiniones de los dos, una por persona: la más nueva */
function joinEndorsements (a, b) {
  const byRater = new Map()
  for (const e of [...(a || []), ...(b || [])]) {
    const prev = byRater.get(e?.ratedBy)
    if (e?.ratedBy && (!prev || (e.issuedAt || 0) > (prev.issuedAt || 0))) byRater.set(e.ratedBy, e)
  }
  return [...byRater.values()].sort((x, y) => (y.issuedAt || 0) - (x.issuedAt || 0)).slice(0, 50)
}

/** Dos cambios al mismo campo: `cur` es lo guardado, `mine` lo de aquí. @type {Record<string, (cur: any, mine: any) => any>} */
const JOIN = {
  lastSeen: (cur, mine) => Math.max(cur || 0, mine || 0),
  changedAt: (cur, mine) => Math.max(cur || 0, mine || 0),
  firstSeen: (cur, mine) => Math.min(cur || mine, mine || cur),
  endorsements: joinEndorsements,
  queryStats: (cur, mine) => ({
    queriesMade: Math.max(cur?.queriesMade || 0, mine?.queriesMade || 0),
    queriesKnown: Math.max(cur?.queriesKnown || 0, mine?.queriesKnown || 0)
  })
}

/**
 * Lo que cambió de `base` a `next`. `forget`: lo que falta en `next` se borra; sin él, se deja.
 * @param {PeerBook} base @param {PeerBook} next @param {{ forget: boolean }} opts
 * @returns {BookChanges}
 */
export function diffBooks (base, next, { forget }) {
  /** @type {BookChanges} */
  const changes = new Map()
  for (const [pk, rec] of Object.entries(next)) {
    const prev = base[pk]
    if (rec === prev) continue
    /** @type {Record<string, any>} */
    const before = prev || {}
    const fields = new Set([...Object.keys(before), ...Object.keys(rec)].filter((k) => !same(before[k], rec[k])))
    if (prev && !fields.size) continue
    for (const { fields: pair } of PAIRS) if (pair.some((k) => fields.has(k))) for (const k of pair) fields.add(k)
    /** @type {Required<RecordChange>} */
    const change = { set: {}, unset: [], was: {}, known: !!prev }
    for (const k of fields) {
      change.was[k] = before[k]
      if (rec[k] === undefined) change.unset.push(k); else change.set[k] = rec[k]
    }
    changes.set(pk, change)
  }
  if (forget) for (const pk of Object.keys(base)) if (!(pk in next)) changes.set(pk, null)
  return changes
}

/**
 * Un cambio pedido a propósito sobre una ficha: se escribe tal cual.
 * @param {string} publickey @param {Record<string, any>} patch
 * @returns {BookChanges}
 */
export const patchOf = (publickey, patch) => new Map([[publickey, { set: { ...patch, publickey, lastSeen: Date.now() } }]])

/**
 * @param {PeerRecord | undefined} cur @param {string} publickey @param {RecordChange} change
 * @returns {PeerRecord | undefined}
 */
function applyToRecord (cur, publickey, { set, unset = [], was, known }) {
  if (!was) return { ...(cur || { publickey, firstSeen: Date.now() }), ...set, publickey }
  if (!cur && known) return undefined   // otro la borró: retocarla no la trae de vuelta
  /** @type {Record<string, any>} */
  const out = { ...cur }
  const paired = new Set()
  for (const { fields, at } of PAIRS) {
    if (!fields.some((k) => k in was)) continue
    for (const k of fields) paired.add(k)
    if (!fields.every((k) => same(out[k], was[k])) && at(set) <= at(out)) continue
    for (const k of fields) if (k in set) out[k] = set[k]; else delete out[k]
  }
  for (const [k, v] of Object.entries(set)) {
    if (paired.has(k)) continue
    if (same(out[k], was[k])) out[k] = v
    else if (JOIN[k]) out[k] = JOIN[k](out[k], v)
  }
  for (const k of unset) if (!paired.has(k) && same(out[k], was[k])) delete out[k]
  return { ...out, publickey: out.publickey || publickey }
}

/**
 * La libreta con los cambios puestos, en una copia.
 * @param {PeerBook} book @param {BookChanges[]} list
 * @returns {PeerBook}
 */
export function applyChanges (book, list) {
  const out = { ...book }
  for (const changes of list) {
    for (const [pk, change] of changes) {
      const rec = change && applyToRecord(out[pk], pk, change)
      if (rec) out[pk] = rec; else delete out[pk]
    }
  }
  return out
}

/**
 * Lo guardado con los cambios de aquí. Lo guardado puede venir de un iframe anterior, que mete la
 * nota privada en la calificación: se saca antes de nada (`privateNotes.js`).
 * @param {any} stored @param {BookChanges[]} list
 * @returns {{ book: PeerBook, dirty: boolean }}  `dirty`: hay que escribirlo
 */
export function updateStored (stored, list) {
  const found = stored && typeof stored === 'object' ? stored : {}
  const clean = takeNotesOutOfBook(found)
  return { book: applyChanges(clean, list), dirty: clean !== found || list.some((c) => c.size > 0) }
}
