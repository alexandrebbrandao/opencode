export * as ServerIdentity from "./server-identity.js"

import { Schema } from "effect"
import { ascending } from "./identifier.js"
import { NonNegativeInt, optional, statics } from "./schema.js"

/** Authentication methods that create a server identity. */
export const Method = Schema.Literals(["password", "ldap", "oidc"]).annotate({
  identifier: "ServerIdentity.Method",
})
export type Method = typeof Method.Type

/** Ways a server session was issued. */
export const SessionMethod = Schema.Literals(["password", "ldap", "oidc", "pairing"]).annotate({
  identifier: "ServerIdentity.SessionMethod",
})
export type SessionMethod = typeof SessionMethod.Type

export const UserStatus = Schema.Literals(["active", "disabled"]).annotate({
  identifier: "ServerIdentity.UserStatus",
})
export type UserStatus = typeof UserStatus.Type

export const UserID = Schema.String.pipe(
  Schema.brand("ServerIdentity.UserID"),
  Schema.annotate({ identifier: "ServerIdentity.UserID" }),
  statics((schema) => ({ create: () => schema.make("usr_" + ascending()) })),
)
export type UserID = typeof UserID.Type

export const SessionID = Schema.String.pipe(
  Schema.brand("ServerIdentity.SessionID"),
  Schema.annotate({ identifier: "ServerIdentity.SessionID" }),
  statics((schema) => ({ create: () => schema.make("sess_" + ascending()) })),
)
export type SessionID = typeof SessionID.Type

/** A directory reached over LDAP. The filter may use `{username}`, which is escaped before substitution. */
export const LdapOptions = Schema.Struct({
  url: Schema.String,
  baseDN: Schema.String,
  bindDN: optional(Schema.String),
  bindPassword: optional(Schema.String),
  userFilter: optional(Schema.String),
  usernameAttribute: optional(Schema.String),
  displayNameAttribute: optional(Schema.String),
  emailAttribute: optional(Schema.String),
  tls: optional(
    Schema.Struct({
      rejectUnauthorized: optional(Schema.Boolean),
      ca: optional(Schema.String),
    }),
  ),
  timeoutMs: optional(NonNegativeInt),
})
export type LdapOptions = typeof LdapOptions.Type

/** An OpenID Connect provider. `redirectURL` must be the exact callback the provider is configured with. */
export const OidcOptions = Schema.Struct({
  issuer: Schema.String,
  clientID: Schema.String,
  clientSecret: optional(Schema.String),
  redirectURL: Schema.String,
  scopes: optional(Schema.Array(Schema.String)),
  /** The claim used as the server username; defaults to `preferred_username`, then `email`, then `sub`. */
  usernameClaim: optional(Schema.String),
  /** Allows a plain-HTTP issuer, for a directory on the same LAN or a test server. */
  insecure: optional(Schema.Boolean),
})
export type OidcOptions = typeof OidcOptions.Type

/**
 * Server access authentication. Any configured provider replaces the shared password with identities stored in
 * this server's database: access then requires a signed-in user (or a pairing link), and the password no longer
 * grants any request, only the right to issue pairing links itself.
 */
export const Options = Schema.Struct({
  /** Local password accounts. `false` disables the channel default for local and dev builds. */
  local: optional(Schema.Boolean),
  ldap: optional(LdapOptions),
  oidc: optional(OidcOptions),
})
export type Options = typeof Options.Type
