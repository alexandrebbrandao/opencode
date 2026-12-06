export * as ServerAuth from "./auth"

import { Context, Layer, Option, Redacted } from "effect"
import { createHmac, timingSafeEqual } from "node:crypto"

import { Flag } from "@opencode/core/flag"
import type { LdapOptions, OidcOptions } from "@opencode/core/server-identity"

import type { ServerOptions } from "./options"

export type DecodedCredentials = {
  readonly username: string
  readonly password: Redacted.Redacted
}

/** How this server accepts a sign-in. `password` is the shared server password; the rest are identities. */
export type Method = "password" | "local" | "ldap" | "oidc"

export type Info = {
  readonly password: Option.Option<string>
  readonly username: string
  readonly methods: ReadonlyArray<Method>
  readonly ldap?: LdapOptions
  readonly oidc?: OidcOptions
}

export const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60

export class Config extends Context.Service<Config, Info>()("@opencode/ServerAuthConfig") {
  static configLayer(input: Pick<Info, "password" | "methods" | "ldap" | "oidc">) {
    return Layer.succeed(this, this.of({ ...input, username: "opencode" }))
  }

  static get layer() {
    return this.configLayer({ password: Option.none(), methods: [] })
  }
}

/**
 * The methods at boot. Any configured identity provider replaces the shared password, as local accounts do;
 * `auth.local: false` disables the channel default so a directory-only server does not also offer local accounts.
 */
export function methodsRequested(options: ServerOptions | undefined): ReadonlyArray<Method> {
  const local =
    options?.auth?.local ??
    Flag.resolve({
      entries: [],
      channel: options?.app?.channel ?? "unknown",
      overrides: process.env.OPENCODE_FLAGS,
    }).local_auth.enabled
  const methods: Method[] = []
  if (local) methods.push("local")
  if (options?.auth?.ldap !== undefined) methods.push("ldap")
  if (options?.auth?.oidc !== undefined) methods.push("oidc")
  if (methods.length > 0) return methods
  return options?.password ? ["password"] : []
}

export function required(config: Info) {
  return config.methods.length > 0
}

/** Whether requests authorize with database sessions instead of the shared password or its signed cookie. */
export function identityEnabled(config: Info) {
  return config.methods.some((method) => method !== "password")
}

export function localEnabled(config: Info) {
  return config.methods.includes("local")
}

export function ldapEnabled(config: Info) {
  return config.methods.includes("ldap")
}

export function oidcEnabled(config: Info) {
  return config.methods.includes("oidc")
}

// Session tokens issued by pairing links are accepted anywhere the password is.
export function authorized(credentials: DecodedCredentials, config: Info) {
  if (Option.isNone(config.password) || credentials.username !== config.username) return false
  const password = Redacted.value(credentials.password)
  return password === config.password.value || verifySession(password, config)
}

// Sessions are signed with a key derived from the server password, so rotating the password revokes every session.
export function issueSession(config: Info, now = Date.now()) {
  if (Option.isNone(config.password)) return
  const expires = String(Math.floor(now / 1000) + SESSION_TTL_SECONDS)
  return `${expires}.${sign(config.password.value, expires)}`
}

export function verifySession(token: string, config: Info, now = Date.now()) {
  if (Option.isNone(config.password)) return false
  const parts = token.split(".")
  if (parts.length !== 2) return false
  const expires = Number(parts[0])
  if (!Number.isSafeInteger(expires) || expires * 1000 <= now) return false
  const expected = Buffer.from(sign(config.password.value, parts[0]))
  const actual = Buffer.from(parts[1])
  return actual.length === expected.length && timingSafeEqual(actual, expected)
}

// Browsers share cookies across ports on the same host, so the name carries the port to keep local servers apart.
export function sessionCookieName(host: string | undefined) {
  const port = URL.parse(`http://${host ?? ""}`)?.port
  return port ? `opencode_session_${port}` : "opencode_session"
}

function sign(password: string, payload: string) {
  const key = createHmac("sha256", password).update("opencode-session-v1").digest()
  return createHmac("sha256", key).update(payload).digest("base64url")
}
