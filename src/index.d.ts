export interface IdentityOptions {
  vaultUrl?: string
  timeoutMs?: number
  /** `false`: no pedir aquí la contraseña de un perfil protegido (la app la pide a su manera). */
  promptUnlock?: boolean
}

export interface ProfileLink { id: string; type: string; value: string; visible?: boolean }
export interface ProfileField { id: string; label: string; value: string; visible?: boolean }

export interface Me {
  publickey: string
  encryptionPubkey?: string
  nickname?: string
  avatar?: string | null
  avatarVisible?: boolean
  links?: ProfileLink[]
  fields?: ProfileField[]
  /** Campos personales estándar (fijos). */
  nombres?: string
  apellidos?: string
  email?: string
  telefono?: string
  direccion?: string
  /** Visibilidad por campo estándar. telefono/direccion ocultos por defecto. */
  nombresVisible?: boolean
  apellidosVisible?: boolean
  emailVisible?: boolean
  telefonoVisible?: boolean
  direccionVisible?: boolean
}

export interface EnvelopeV1 {
  v: 1
  iv: string
  ct: string
  wrap: Record<string, { iv: string; ct: string }>
}

export interface EncryptRecipient {
  token: string
  encryptionPubkey: string
}

/** A rating as it travels: signed, and with no private note (`notes` is always `''`). */
export interface SignedRating {
  subject: string
  rating: number
  notes: string
  ratedBy: string
  issuedAt: number
  signature: string
}

/**
 * A rating as it is kept in the book. Without `signature`, a private note was taken out of it:
 * it counts here and cannot be shown to anyone.
 */
export type StoredRating = Omit<SignedRating, 'signature'> & { signature?: string }

export interface QueryStats {
  queriesMade: number
  queriesKnown: number
}

export interface PeerInfo {
  publickey: string
  encryptionPubkey?: string
  nickname?: string
  rating?: number
  /** Your private note on them (`setRating`, `setPeerNotes`). Never signed nor handed out. */
  notes?: string
  /** When `notes` last changed. */
  notesAt?: number
  myRating?: StoredRating | null
  endorsements?: StoredRating[]
  queryStats?: QueryStats
  firstSeen?: number
  lastSeen?: number
  /** You blocked them (private, never published). */
  blocked?: boolean
  changedAt?: number
  /** In your contact book (`addContact`). */
  isContact?: boolean
  /** Your private notes on the contact. */
  contactNotes?: string
  /** The last proxy token they were seen on. */
  lastToken?: string
  /** Their verified profile card (`adoptPeerCard`). */
  card?: ProfileCard | null
}

/** La tarjeta de perfil de una persona: sus aparatos, sellada por su cuenta. */
export interface ProfileCard { profileId: string; seq: number; keys: any[]; [k: string]: any }

export interface Challenge {
  nonce: string
}

export interface ChallengeResponse {
  nonce: string
  publickey: string
  encryptionPubkey?: string
  signature: string
}

export interface VerifyResult {
  ok: boolean
  publickey?: string
  encryptionPubkey?: string | null
  peer?: PeerInfo
}

export interface IdentityExport {
  version: number
  privateJwk: Record<string, any>
  publicJwk: Record<string, any>
  me: Me | null
  peers: Record<string, PeerInfo>
  exportedAt: string
}

export class Identity {
  static connect (options?: IdentityOptions): Promise<Identity>
  static current (): Identity | null
  constructor (options?: IdentityOptions)
  ready (): Promise<Identity>
  destroy (): void
  readonly me: Me | null
  makeChallenge (): Promise<Challenge>
  signChallenge (nonce: string): Promise<ChallengeResponse>
  verifyResponse (response: ChallengeResponse): Promise<VerifyResult>
  getPeer (publickey: string): Promise<PeerInfo | null>
  setNickname (publickey: string, nickname: string): Promise<PeerInfo>
  /** Private block: not signed, not published; travels with your contacts. */
  setBlocked (publickey: string, blocked: boolean): Promise<PeerInfo>
  /**
   * Rates someone (signed, 0–5) and keeps `notes` privately in their record. Without a number, or
   * with a 0 plus a note on someone you had not rated, only the note is saved. An empty note
   * leaves the current one as it is: use `setPeerNotes` to delete it.
   */
  setRating (publickey: string, rating: number | null | undefined, notes?: string): Promise<PeerInfo>
  /** Your private note on someone, without rating them. `''` deletes it. */
  setPeerNotes (publickey: string, notes: string): Promise<PeerInfo>
  listPeers (): Promise<PeerInfo[]>
  forgetPeer (publickey: string): Promise<void>
  addContact (input: {
    publickey: string
    nickname?: string
    encryptionPubkey?: string
    lastToken?: string
    notes?: string
  }): Promise<PeerInfo>
  updateContact (
    publickey: string,
    patch: Partial<{ nickname: string; encryptionPubkey: string; lastToken: string; contactNotes: string }>
  ): Promise<PeerInfo | null>
  removeContact (publickey: string): Promise<PeerInfo | null>
  listContacts (): Promise<PeerInfo[]>
  /** Firma `data`. `publickey` es la llave de ESTE aparato; `profileId` y `chain` dicen a nombre de quién y lo prueban. */
  signData (data: any): Promise<{ signature: string; publickey: string; profileId: string; chain: Acta[] }>
  requestAssertion (args: { audience: string; nonce: string; scopes?: AssertionScope[]; ttlMs?: number; onBehalfOf?: string }): Promise<Assertion>
  /** Qué le has concedido a cada aplicación (permiso por origen). */
  listGrants (): Promise<Array<{ origin: string; scopes: AssertionScope[]; at: number; lastUsed: number; onBehalfOf?: string }>>
  /**
   * Retirar lo concedido a una aplicación: la próxima vez que pida, se vuelve a preguntar.
   * `onBehalfOf` identifica a una aplicación que entra por el puente (el mismo origen para todas).
   */
  revokeGrant (origin: string, onBehalfOf?: string): Promise<{ ok: boolean }>
  setMyNickname (nickname: string): Promise<{ me: Me }>
  getEncryptionPubkey (): Promise<string>
  encrypt (recipients: EncryptRecipient[], plaintext: string): Promise<EnvelopeV1>
  decrypt (
    senderEncryptionPubkey: string,
    myToken: string,
    envelope: EnvelopeV1
  ): Promise<{ plaintext: string }>
  mergeEndorsements (
    subject: string,
    endorsements: SignedRating[],
    askerPubkey?: string | null
  ): Promise<{ merged: number; total: number }>
  /** What you can answer to someone else's question: only signed ratings, never a private note. */
  getRatingsForSubject (
    subject: string
  ): Promise<{ mine: SignedRating | null; endorsements: SignedRating[] }>
  recordQuery (askerPubkey: string, subject?: string): Promise<PeerInfo | null>
  /** Firma un certificado de delegación de capacidad para una sub-clave de dispositivo. */
  signDelegation (sub: string, scope: string | string[], opts?: DelegationOpts): Promise<{ cert: CapabilityCert }>
  /** Revoca una delegación por su nonce. */
  revokeDelegation (nonce: string): Promise<{ ok: true; revokedAt: number }>
  /** Lista las delegaciones emitidas + la lista de revocación. */
  listDelegations (): Promise<{ issued: IssuedDelegation[]; revoked: { nonce: string; revokedAt: number }[] }>
  exportIdentity (): Promise<IdentityExport>
  importIdentity (blob: IdentityExport | Record<string, any>): Promise<{ me: Me }>
  syncConnect (clientId: string): Promise<{ accessToken: string; expiresAt: number }>
  syncDisconnect (): Promise<void>
  syncUnlock (passphrase: string): Promise<{ ok: boolean }>
  syncLock (): Promise<void>
  syncStatus (): Promise<SyncStatus>
  syncNow (): Promise<SyncStatus>
  onSync (handler: (event: SyncEvent) => void): () => void
  // vault (este dispositivo es cliente de un vault externo)
  /**
   * Empareja este aparato con la bóveda a partir de la invitación (el QR v2 ya leído, como
   * objeto). `join`: `'new'` crea una cuenta más, `'current'` sigue con la abierta, `'adopt'`
   * la lleva a vivir en la bóveda.
   */
  enrollDevice (qr: VaultInvitation, opts?: { label?: string; join?: 'new' | 'current' | 'adopt'; account?: string | null }): Promise<{ ok: boolean; deviceId: string; master: string; exp?: number; scope?: string[]; [k: string]: any }>
  vaultStatus (): Promise<any>
  vaultSign (payload: any): Promise<{ signature: string; publickey: string }>
  /**
   * El almacén de hilos EN la bóveda, cifrado de punta a punta con la clave de contenido del
   * perfil. Sin esa clave lanza `code: 'no-content-key'` en vez de mandarlo en claro (≥ 0.91.0);
   * sin emparejar, `not-paired`; si la bóveda no contesta, `vault-no-reply`.
   */
  vaultStore (method: string, args?: any): Promise<any>
  /** El TURN y el buzón del cajón `transport` de la bóveda; el cajón no sale del iframe. */
  vaultTransport (op?: 'status'): Promise<{ turn: boolean, mailbox: boolean }>
  vaultTransport (op: 'ice'): Promise<{ iceServers: Array<{ urls: string | string[], username?: string, credential?: string }>, expires: number }>
  vaultTransport (op: 'mailbox'): Promise<{ put: string, get: string, key: string, expires: number }>
  /** `vaultTransport('ice' | 'mailbox')` con la forma de la opción `transport` de `@dotrino/proxy-client`. */
  readonly transport: {
    ice (): Promise<{ iceServers: Array<{ urls: string | string[], username?: string, credential?: string }>, expires: number }>
    mailbox (): Promise<{ put: string, get: string, key: string, expires: number }>
  }
  listVaultDevices (): Promise<{ devices: any[]; revoked: any[] }>
  /**
   * Pedidos de aprobación de la cuenta activa (o de otra, con `profile`).
   *
   * Cada pedido trae `ctx` —qué comando está pidiendo las claves y desde qué carpeta— ya
   * abierto: viaja sellado a la llave de cifrado de este aparato y se descifra aquí dentro.
   * `ctxError` si no se pudo abrir; sin ninguno de los dos, el pedido no dijo qué corría.
   */
  vaultApprovals (op: 'approvals' | 'approve' | 'deny', args?: { id?: string; profile?: string; notify?: boolean }): Promise<any>
  /** Los pedidos de TODAS las cuentas de este dispositivo que aprueban, sin cambiar la activa. */
  vaultApprovalsAll (args?: { notify?: boolean }): Promise<Array<{ profile: string; name: string; current: boolean; items: ApprovalRequest[]; notices?: VaultNotice[]; error?: string }>>
  canApproveVault (): Promise<boolean>
  getVaultCert (): Promise<any>
  onVault (handler: (payload: any) => void): () => void
  /** El perfil ACTIVO de este aparato (el que usan las apps; `@dotrino/store` se ata a él). */
  currentProfile (): Promise<{ id: string; name?: string; pubkey?: string } | null>
  /** Los perfiles de este aparato. */
  listProfiles (): Promise<Array<{ id: string; name?: string; pubkey?: string; current?: boolean; avatar?: string; vault?: boolean; approve?: boolean; vaults?: Array<{ comm: string | null; master: string; id: string; label: string }> }>>
  /** Cambia el perfil activo (la app recarga: no es reactivo). */
  switchProfile (id: string): Promise<any>
  /** Cifra con la llave de la CUENTA: el sobre lleva la marca `t: 'dotrino-cek'` y lo abren todos los aparatos del acta. */
  sealContent (plaintext: string): Promise<{ t: 'dotrino-cek'; gen: number; iv: string; ct: string }>
  /** Abre un sobre de la cuenta (cualquier generación que este aparato tenga). */
  openContent (envelope: { gen: number; iv: string; ct: string; t?: string }): Promise<string>
  /** Mi copia de la llave de la cuenta vigente, o null si todavía no me la han envuelto. */
  contentKey (): Promise<{ gen: number; cek: string } | null>
  /**
   * El ACTA DE PERFIL vigente de este aparato (quién es de la cuenta y qué puede cada uno),
   * si me consideran master y mis permisos efectivos. `null` si este perfil aún no tiene acta.
   */
  profileActa (): Promise<ProfileActa | null>
  /** La cadena de selladores para mandar junto a una firma: `[génesis, …cambios de sellador…, acta actual]`. */
  sealerChain (): Promise<Acta[]>
  /** El candado del perfil activo. */
  profileLockStatus (): Promise<{ protected: boolean; locked: boolean }>
  /** Abre el perfil activo con su contraseña o PIN (la prueba queda por pestaña). */
  unlockProfile (password: string): Promise<any>
  /** Protege el perfil ACTIVO con contraseña o PIN (local de este aparato). */
  setProfilePassword (password: string): Promise<{ ok: true }>
  /** Quita la protección (requiere el perfil abierto). */
  removeProfilePassword (): Promise<{ ok: true }>
  /** Crea un perfil nuevo y lo deja activo (la app recarga). `forVault`: nace para adoptar la cuenta de una bóveda. */
  createProfile (name?: string, opts?: { forVault?: boolean }): Promise<{ id: string; name?: string; pubkey: string; pendingJoin: boolean }>
  /**
   * Entra con `nombre@AB12-CD34-EF56` y contraseña (OPAQUE: la contraseña no sale de aquí).
   * Errores con `code`: `login-failed`, `too-many-tries` (con `waitMs`), `no-vault`.
   */
  loginWithPassword (opts: { address: string; password: string; remember?: boolean; label?: string; proxyUrl?: string | null }): Promise<{ id: string; name: string; address: string; user: string; sid: string; volatile: boolean }>
  /** Tu `me` completo (incluye lo oculto). */
  getMe (): Promise<Me>
  /** Renombra un perfil (o el activo, sin `id`). */
  renameProfile (id: string | null, name: string): Promise<{ id: string; name: string }>
  /** Borra un perfil y sus datos (no el único). */
  deleteProfile (id: string): Promise<{ wasCurrent: boolean; [k: string]: any }>
  /** La tarjeta de perfil de esta cuenta (sale del acta), o `null`. */
  profileCard (): Promise<ProfileCard | null>
  /** Guarda la tarjeta de otra persona en su ficha de contacto, verificándola. */
  adoptPeerCard (card: ProfileCard): Promise<{ adopted: boolean; reason: string; devices: number }>
  /** Actualiza tu perfil (merge): no pisa lo que no mandes. */
  updateMe (patch: Partial<Me> & Record<string, any>): Promise<{ me: Me }>
  // self-vault (este dispositivo ES el vault, daemon dentro del iframe)
  selfVaultStatus (): Promise<{ enabled: boolean; running: boolean }>
  setSelfVault (enabled: boolean): Promise<{ ok: true; enabled: boolean }>
  selfVaultPairing (opts?: any): Promise<any>
  selfVaultPending (): Promise<any[]>
  selfVaultMachines (): Promise<any[]>
  selfVaultApprove (deviceId: string, code: string): Promise<any>
  selfVaultReject (deviceId: string): Promise<{ ok: true }>
  /** Por `sub` (su llave) quita el aparato entero; un `nonce` suelto retira solo ese certificado. */
  selfVaultRevoke (target: string | { sub?: string; nonce?: string }): Promise<any>
  selfVaultProbe (pubkeys: string[]): Promise<{ online: string[] }>
  onSelfVault (handler: (payload: any) => void): () => void
  on (event: 'peer_updated' | 'me_updated' | 'sync' | 'vault' | 'selfVault', handler: (payload: any) => void): () => void
  /** Quitar un APARATO: sale del acta y se le retiran todos sus certificados. */
  revokeDevice (sub: string): Promise<any>
  /** Los miembros del acta del perfil, con su id legible. */
  profileMembers (): Promise<any>
  /** Qué es ESTE aparato en el acta del perfil (sus permisos). */
  myMembership (): Promise<any>
  /** La cadena de actas desde `sinceSeq`. */
  actaHistory (opts?: { sinceSeq?: number }): Promise<any>
  /** Los que estuvieron en las actas de la ventana del historial y ya no están. */
  pastMembers (): Promise<any>
  /** ¿Puede ESTE aparato sellar el acta del perfil? */
  isMaster (): Promise<boolean>
  admitMember (member: Record<string, any>): Promise<any>
  /** Registra la llave de cifrado de un miembro ya admitido. */
  setMemberEncPub (args: { pub: string; encPub: string }): Promise<any>
  setCaps (pub: string, caps: string[]): Promise<any>
  /** Los permisos de VARIOS miembros en una sola acta: `[{ pub, caps }]`. */
  setCapsMany (changes: Array<{ pub: string; caps?: string[]; cn?: string | null }>): Promise<any>
  setLabel (pub: string, label: string): Promise<any>
  removeMember (pub: string): Promise<any>
  handoverMaster (to: string, member?: Record<string, any> | null): Promise<any>
  renounceCaps (caps: string[]): Promise<any>
  absorbRenounce (record: any): Promise<any>
  adoptActa (acta: Acta): Promise<any>
  /** Une ESTE perfil a la cuenta de otro (solo si nació para eso). */
  joinProfile (acta: Acta): Promise<any>
  /** Marca este perfil como nacido para ADOPTAR la cuenta de otro. */
  prepareForAdoption (): Promise<any>
  /** Rota la clave de contenido del perfil. */
  rotateContentKey (): Promise<any>
  /** Abre un sobre de un cajón de secretos con la envoltura dirigida a este aparato. */
  openSealedValue (args?: { wrap?: any; envelope?: any }): Promise<any>
  /** Desempareja este aparato de su bóveda. */
  unpairDevice (): Promise<any>
  /** Administrar la bóveda (admitir, expulsar…) con el papel de este aparato. */
  vaultAdmin (op: string, args?: Record<string, any> & { to?: string }): Promise<any>
  /** Registrar el token de push de una app nativa. */
  registerPush (args?: { token?: string; kind?: string }): Promise<any>
  canAdminVault (): Promise<boolean>
  /** Los inicios de sesión con contraseña que guarda la bóveda de esta pestaña. */
  selfVaultLogins (): Promise<any[]>
  selfVaultLoginAdd (opts?: { user?: string; password?: string; label?: string; caps?: string[] }): Promise<any>
  selfVaultLoginPasswd (opts?: { user?: string; oldPassword?: string; newPassword?: string }): Promise<{ ok: boolean; user?: string }>
  selfVaultBackupDrawers (): Promise<any>
  selfVaultBackupExport (opts?: { drawers?: string[] | null; password?: string }): Promise<{ file: any; summary: any }>
  selfVaultBackupPlan (opts?: { file?: any; password?: string; drawers?: string[] | null; map?: Record<string, string> }): Promise<any>
  selfVaultBackupImport (opts?: { file?: any; password?: string; drawers?: string[] | null; map?: Record<string, string>; onConflict?: string | null; decisions?: Record<string, any> }): Promise<any>
  selfVaultLoginClose (opts?: { user?: string; sid?: string | null }): Promise<any>
  selfVaultLoginUnblock (user: string): Promise<any>
  selfVaultLoginRemove (user: string): Promise<any>
  /** Salir de una cuenta abierta con contraseña (sin `id`, la activa). */
  logoutLogin (id?: string | null): Promise<any>
  /** El subconjunto PÚBLICO del perfil (lo marcado visible). */
  publicMe (): Promise<Partial<Me> & Record<string, any>>
  /** Cómo fue el último empujón del perfil a la bóveda. */
  profilePushState (): Promise<{ ok: boolean | null; at: number; error: string | null }>
}

/** Un miembro del acta: su llave pública y lo que el acta le deja hacer. */
export interface ActaMember {
  pub: string
  label?: string
  caps?: string[]
  /** Servicio o pieza del perfil (p. ej. `'vault'`, la llave de comunicación de una bóveda). */
  cn?: string
  /** Con `cn: 'vault'`: la maestra de esa bóveda. */
  vault?: string
  encPub?: string
  [k: string]: any
}

/** El acta de perfil, sellada por su cuenta (`dotrino-vault/docs/acta-de-perfil.md`). */
export interface Acta {
  v: number
  profileId: string
  seq: number
  members: ActaMember[]
  sealedBy?: string
  sig?: string
  [k: string]: any
}

export interface ProfileActa { acta: Acta; isMaster: boolean; myCaps: string[] }

/** La invitación de una bóveda (el QR v2 de `dotrino-vault pair`, ya leído). */
export interface VaultInvitation { v?: number; iss?: string; conn?: string; proxy?: string; token?: string; sn: string; m?: string; [k: string]: any }

export interface SyncStatus {
  kind?: 'identity' | 'store'
  connected: boolean
  unlocked: boolean
  dirty: boolean
  lastError?: string | null
}

export interface SyncEvent {
  kind: 'identity' | 'store'
  status: 'connected' | 'disconnected' | 'unlocked' | 'locked' | 'syncing' | 'synced' | 'conflict' | 'offline' | 'error'
  error?: string
  ts: number
}

// ----- delegación de capacidad (sub-clave de dispositivo con scope/exp/revocación) -----

/** Certificado de delegación firmado por la maestra (`iss`) para una sub-clave (`sub`). */
export interface CapabilityCert {
  v: 1
  iss: string            // pubkey JWK string de la identidad maestra (emisor)
  sub: string            // pubkey JWK string de la clave de dispositivo (sujeto)
  scope: string | string[]
  iat: number            // ms epoch
  exp: number            // ms epoch (tope MAX_DELEGATION_MS)
  nonce: string          // mango de revocación
  sig: string            // base64 de la firma cruda ECDSA de la maestra sobre el cuerpo canónico
}
export interface DelegationOpts { ttlMs?: number; exp?: number; nonce?: string; label?: string }
export interface IssuedDelegation { nonce: string; sub: string; scope: string | string[]; iat: number; exp: number; label?: string; revokedAt?: number }
/** Sub-clave de dispositivo generada localmente (la privada nunca va a la maestra). */
export interface DeviceKey { publickey: string; privateJwk: JsonWebKey; publicJwk: JsonWebKey; label: string; createdAt: number; deviceId: string }

export const MAX_DELEGATION_MS: number
export const DEFAULT_DELEGATION_MS: number
/** Genera una sub-clave de dispositivo `D` (corre EN el dispositivo). */
export function makeDeviceKey (opts?: { label?: string }): Promise<DeviceKey>
/** id corto y estable de un pubkey (sha-256 hex de los campos canónicos del JWK). */
export function pubkeyId (publicJwkStr: string): Promise<string>
/** Firma datos con una clave de dispositivo (formato byte-idéntico a signData). */
export function signWithDevice (args: { privateJwk: JsonWebKey; data: any }): Promise<{ signature: string; publickey: string }>

/** ¿`signature` es la firma de `publickey` sobre `data` (JSON canónico)? */
export function verifyDeviceSig (args: { publickey: string; data: any; signature: string }): Promise<boolean>
/** Verifica un certificado de delegación (firma de la maestra + exp + scope + sub + revocación). */
export function verifyDelegation (args: { cert: CapabilityCert; expectedScope?: string; expectedSub?: string; now?: number; revoked?: ((nonce: string) => boolean) | Set<string> | Record<string, any> }): Promise<{ ok: boolean; reason?: string; iss?: string; sub?: string; scope?: string | string[]; iat?: number; exp?: number; nonce?: string }>
/** Verifica la cadena de una acción/pin delegado: D firmó + cert prueba D←P + scope/exp/revocación. */
export function verifyChain (args: { data: any; signature: string; cert: CapabilityCert; expectedScope?: string; trustedIssuer?: string; now?: number; revoked?: ((nonce: string) => boolean) | Set<string> | Record<string, any> }): Promise<{ ok: boolean; reason?: string; issuer?: string; device?: string }>

// ----- Prueba firmada con destinatario y vigencia (`@dotrino/identity/assertion`) -----

export type AssertionScope = 'id:whoami' | 'profile:name' | 'profile:avatar' | 'profile:email' | 'profile:social'

export interface AssertionClaims { name?: string; avatar?: string; email?: string; links?: ProfileLink[] }

export interface Assertion {
  v: 1
  op: 'assertion'
  sub: string              // profileId: la identidad a la que se atribuye
  aud: string              // PARA QUIÉN vale
  nonce: string            // el reto de quien pide, de un solo uso
  iat: number              // ms epoch
  exp: number              // ms epoch (tope ASSERTION_MAX_TTL_MS desde iat)
  scopes: AssertionScope[]
  claims: AssertionClaims
  signature: string        // firma del aparato firmante sobre el cuerpo canónico
  publickey: string        // quién firmó (miembro del acta con `sign`)
  chain: any[]             // cadena de actas que prueba que ese firmante es del perfil
}

export interface VerifiedAssertion {
  ok: boolean
  reason?: string
  profileId?: string
  signer?: string
  seq?: number
  scopes?: AssertionScope[]
  claims?: AssertionClaims
  aud?: string
  exp?: number
}

export const ASSERTION_MAX_TTL_MS: number
export const ASSERTION_DEFAULT_TTL_MS: number
export const ASSERTION_MAX_SKEW_MS: number
export const SCOPES: readonly AssertionScope[]
export const SCOPE_CLAIMS: Readonly<Record<AssertionScope, readonly string[]>>
/** Un reto de un solo uso, para quien pide la prueba. */
export function newAssertionNonce (): string
export function cleanScopes (scopes?: string[]): AssertionScope[]
export function claimsAllowed (scopes?: string[]): Set<string>
export function assertionBody (args: { sub: string; aud: string; nonce: string; scopes?: string[]; claims?: AssertionClaims; iat: number; exp: number }): Omit<Assertion, 'signature' | 'publickey' | 'chain'>
/** ¿Vale esta prueba, PARA MÍ y AHORA? `audience` y `nonce` son obligatorios; sin modo permisivo. */
export function verifyAssertion (assertion: Assertion, opts: { audience: string; nonce: string; expectedProfileId?: string | null; now?: number; maxSkewMs?: number }): Promise<VerifiedAssertion>
/** ¿Este contenido firmado (un pin, una atestación) va dirigido a mí? `aud` obligatorio; `exp` opcional. */
export function verifySignedFor (args: { data: any; signature: string; publickey: string; chain: any[]; audience: string; expectedProfileId?: string | null; now?: number; maxSkewMs?: number }): Promise<{ ok: boolean; reason?: string; profileId?: string; signer?: string; seq?: number; aud?: string }>
export function signedFor (identity: { signData: (d: object) => Promise<{ signature: string; publickey: string; chain?: any[] }> }, opts: { aud: string; fields?: object; ttlMs?: number; now?: number }): Promise<{ body: Record<string, any>; signature: string; publickey: string; chain: any[] }>

// ----- Sesiones: entrar sin enrolar (`@dotrino/identity/session`) -----

export type SessionScope = 'id:whoami' | 'vault:store'

export interface SessionPaper {
  v: 1
  op: 'session'
  sid: string        // el identificador que el usuario ve para poder cerrarla
  s: string          // pubkey de la sesión (vive en el aparato prestado)
  by: string         // pubkey del aparato que la respalda (miembro del acta)
  origin: string     // dónde vale
  scopes: SessionScope[]
  iat: number
  exp: number        // vence por reloj: una sesión ES temporal
  sig: string        // firma del aparato que respalda
}

export interface VerifiedSession {
  ok: boolean
  reason?: string
  profileId?: string
  seq?: number
  sid?: string
  s?: string
  by?: string
  origin?: string
  scopes?: SessionScope[]
  exp?: number
}

export const SESSION_SCOPES: readonly SessionScope[]
export const SESSION_FORBIDDEN: readonly string[]
export const SESSION_DEFAULT_TTL_MS: number
export const SESSION_MAX_TTL_MS: number
export function newSessionId (): string
export function cleanSessionScopes (scopes?: string[]): SessionScope[]
export function signSession (args: { sid: string; s: string; by: string; origin: string; scopes?: string[]; ttlMs?: number; now?: number }, sign: (body: any) => Promise<any>): Promise<SessionPaper>
/** ¿Vale este papel AHORA? La cadena de actas es obligatoria: sin ella no se puede juzgar. */
export function verifySession (paper: SessionPaper, opts: { chain: any[]; expectedProfileId?: string | null; origin?: string | null; now?: number; maxSkewMs?: number }): Promise<VerifiedSession>
/** ¿Firmó esta sesión esto, y su papel lo cubría? */
export function verifySessionSigned (args: { data: any; signature: string; session: SessionPaper; chain: any[]; scope?: SessionScope | null; origin?: string | null; expectedProfileId?: string | null; now?: number }): Promise<VerifiedSession>

/** Un pedido de aprobación tal y como lo ve la pantalla que dice que sí o que no. */
export interface ApprovalRequest {
  id: string
  ns: string
  deviceId: string | null
  label: string
  ts: number
  exp: number
  /** Qué comando está pidiendo las claves, ya descifrado. `null`/ausente si no lo dijo. */
  ctx?: ProcessContext | null
  /** Por qué no se pudo abrir el comando (`no-key`, `profile-locked`, `cannot-open`). */
  ctxError?: string
  /** La bóveda no pudo sellarlo para este aparato (`no-enc-key`, `seal-failed`). */
  ctxSealed?: boolean
  ctxReason?: string
}

/**
 * Lo que la bóveda cuenta a quien aprueba, de las últimas 24 h (`notices` de `approvals`).
 * `ev`: `updated`, `update-needs-root`, `pairing-contested`, `log-anchor`, `delivered` o
 * `answered` (un pedido que se cerró: `outcome` dice cómo y `by` quién lo contestó).
 */
export interface VaultNotice {
  id: string
  ev: string
  ts: number
  kind?: string
  ns?: string | null
  deviceId?: string | null
  label?: string
  outcome?: 'approved' | 'denied' | 'blocked' | 'ignored' | 'withdrawn' | 'expired'
  by?: string | null
  request?: string | null
  product?: string
  version?: string
  from?: string | null
  [k: string]: unknown
}

/** Qué proceso pide, y si lo comprobó el kernel (`proc`) o solo lo dice él (`declared`). */
export interface ProcessContext {
  pid: number | null
  uid: number | null
  exe: string
  cwd: string
  argv: string[]
  truncated: boolean
  user: string
  host: string
  verified: 'proc' | 'declared'
}
