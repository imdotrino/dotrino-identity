/**
 * LO QUE LEE UNA PERSONA CUANDO SU BÓVEDA ES ANTERIOR A LA 0.209.0.
 *
 * Emparejar y entrar con contraseña van sellados desde el saludo, y una bóveda anterior no lo
 * entiende: calla. No se distingue desde fuera de una apagada, así que se dicen las dos cosas y
 * qué hacer en cada una.
 *
 * Se traduce en la página del iframe (`vault.js`) y no donde nace el error: el `code` y el texto en
 * inglés son para quien programa y no cambian. Las apps ya publicadas enseñan el texto que les
 * llega, así que lo ven sin actualizarse.
 */

/** La primera bóveda que entiende un emparejamiento y una entrada con contraseña sellados. */
export const FIRST_SEALED_VAULT = '0.209.0'

/** Qué se estaba haciendo, por método. Lo que no está aquí conserva su texto. */
const DOING = /** @type {Record<string, 'pair' | 'login'>} */ ({ vaultPair: 'pair', vaultAdopt: 'pair', loginWithPassword: 'login' })
/** Los errores que da una bóveda anterior (o una apagada). */
const CODES = new Set(['vault-no-reply', 'vault-unsealable', 'no-answer', 'no-encpub'])

// AL PUBLICAR UNA BÓVEDA PARA MAC Y WINDOWS se quita la frase que las nombra.
const TEXT = {
  es: {
    pair: `Tu bóveda no contestó. Si es anterior a la ${FIRST_SEALED_VAULT}, actualízala y crea otra invitación. En Mac y Windows todavía no hay versión nueva, así que por ahora no se pueden emparejar aparatos con ella. Si ya está al día, comprueba que esté encendida y crea otra invitación.`,
    login: `Tu bóveda no contestó. Si es anterior a la ${FIRST_SEALED_VAULT}, actualízala y vuelve a entrar. En Mac y Windows todavía no hay versión nueva, así que por ahora no se puede entrar con contraseña. Si ya está al día, comprueba que esté encendida.`
  },
  en: {
    pair: `Your vault did not answer. If it is older than ${FIRST_SEALED_VAULT}, update it and create another invitation. There is no new version for Mac and Windows yet, so for now you cannot pair devices with it. If it is up to date, check that it is on and create another invitation.`,
    login: `Your vault did not answer. If it is older than ${FIRST_SEALED_VAULT}, update it and sign in again. There is no new version for Mac and Windows yet, so for now you cannot sign in with a password. If it is up to date, check that it is on.`
  }
}

/**
 * El texto para la persona, o `null` si ese error no es de esto.
 * @param {{ method: string, code?: string, lang?: unknown }} o  `lang`: el de la app; si no lo dice, el del navegador
 * @returns {string | null}
 */
export function oldVaultText ({ method, code, lang }) {
  const doing = Object.hasOwn(DOING, method) ? DOING[method] : null
  if (!doing || !code || !CODES.has(code)) return null
  return TEXT[String(lang || '').toLowerCase().startsWith('en') ? 'en' : 'es'][doing]
}
