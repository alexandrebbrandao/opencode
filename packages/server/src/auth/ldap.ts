import { Effect } from "effect"
import type { Client } from "ldapts"

import { ProviderUnavailableError } from "@opencode/core/server-identity"
import type { LdapOptions, Profile } from "@opencode/core/server-identity"

/** The two operations sign-in needs from a directory, so tests can answer without a real server. */
export interface Directory {
  readonly search: (filter: string) => Effect.Effect<ReadonlyArray<DirectoryEntry>, ProviderUnavailableError>
  /** `invalid` is the directory rejecting the credentials; the other value proves the bind succeeded. */
  readonly bind: (dn: string, password: string) => Effect.Effect<"ok" | "invalid", ProviderUnavailableError>
}

export type DirectoryEntry = {
  readonly dn: string
  readonly attributes: Readonly<Record<string, string | ReadonlyArray<string> | undefined>>
}

export interface LdapProvider {
  readonly verify: (username: string, password: string) => Effect.Effect<Profile | undefined, ProviderUnavailableError>
}

const DEFAULT_FILTER = "(uid={username})"
const DEFAULT_TIMEOUT_MS = 10_000

/** RFC 4515 escaping, so a username can never widen the search filter. */
export function escapeFilter(value: string) {
  return value.replace(/[\\*()\0]/g, (character) => `\\${character.charCodeAt(0).toString(16).padStart(2, "0")}`)
}

export function makeDirectory(options: LdapOptions): Directory {
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS
  const clientOptions = {
    url: options.url,
    timeout,
    connectTimeout: timeout,
    tlsOptions: options.tls
      ? { rejectUnauthorized: options.tls.rejectUnauthorized ?? true, ca: options.tls.ca }
      : undefined,
  }
  const unavailable = (reason: string) => new ProviderUnavailableError({ provider: "ldap", reason })
  const withClient = <A>(operation: (client: Client) => Promise<A>) =>
    Effect.tryPromise({
      try: async () => {
        const { Client } = await import("ldapts")
        const client = new Client(clientOptions)
        try {
          return await operation(client)
        } finally {
          await client.unbind().catch(() => undefined)
        }
      },
      catch: (cause) => unavailable(cause instanceof Error ? cause.message : String(cause)),
    })

  return {
    search: (filter) =>
      withClient(async (client) => {
        if (options.bindDN !== undefined) await client.bind(options.bindDN, options.bindPassword ?? "")
        const result = await client.search(options.baseDN, {
          scope: "sub",
          filter,
          attributes: [
            options.usernameAttribute ?? "uid",
            options.displayNameAttribute ?? "cn",
            options.emailAttribute ?? "mail",
          ],
        })
        return result.searchEntries.map((entry) => {
          const attributes: Record<string, string | ReadonlyArray<string> | undefined> = {}
          for (const [key, value] of Object.entries(entry)) {
            if (key === "dn" || value === undefined) continue
            // ldapts returns buffers for binary attributes; the three mapped attributes are always text.
            attributes[key] = Buffer.isBuffer(value)
              ? value.toString("utf8")
              : typeof value === "string"
                ? value
                : undefined
          }
          return { dn: entry.dn, attributes }
        })
      }),
    bind: (dn, password) =>
      withClient(async (client) => {
        try {
          await client.bind(dn, password)
          return "ok" as const
        } catch (cause) {
          // LDAP result code 49 is invalidCredentials; anything else is the directory failing, not the password.
          if (isInvalidCredentials(cause)) return "invalid" as const
          throw cause
        }
      }),
  }
}

function isInvalidCredentials(cause: unknown) {
  if (typeof cause !== "object" || cause === null) return false
  if (!("code" in cause)) return false
  return cause.code === 49 || cause.code === "49"
}

function first(value: string | ReadonlyArray<string> | undefined) {
  return typeof value === "string" ? value : value?.[0]
}

/**
 * Maps a submitted username and password to the directory profile, or `undefined` for rejected credentials.
 * The filter must contain `{username}`; a fixed filter would accept one entry's password for every name.
 */
export function makeLdapProvider(options: LdapOptions, directory: Directory = makeDirectory(options)): LdapProvider {
  const filter = options.userFilter ?? DEFAULT_FILTER
  if (!filter.includes("{username}"))
    throw new Error("auth.ldap.userFilter must contain {username} to select the signing-in account")

  return {
    verify: Effect.fn("ServerAuth.ldap.verify")(function* (username, password) {
      // An empty password on many directories is an unauthenticated bind, which succeeds.
      if (password === "") return undefined
      const entries = yield* directory.search(filter.replaceAll("{username}", escapeFilter(username)))
      if (entries.length === 0) return undefined
      if (entries.length > 1)
        yield* new ProviderUnavailableError({
          provider: "ldap",
          reason: "userFilter matched more than one entry",
        })
      const entry = entries[0]
      if (entry === undefined) return undefined
      if ((yield* directory.bind(entry.dn, password)) === "invalid") return undefined
      const displayName = first(entry.attributes[options.displayNameAttribute ?? "cn"])
      const email = first(entry.attributes[options.emailAttribute ?? "mail"])
      return {
        method: "ldap",
        externalID: entry.dn,
        username: first(entry.attributes[options.usernameAttribute ?? "uid"]) ?? username,
        ...(displayName !== undefined ? { displayName } : {}),
        ...(email !== undefined ? { email } : {}),
      }
    }),
  }
}
