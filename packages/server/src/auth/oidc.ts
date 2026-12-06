import { Effect } from "effect"

import { ProviderUnavailableError } from "@opencode/core/server-identity"
import type { OidcOptions, Profile } from "@opencode/core/server-identity"

export interface OidcProvider {
  readonly authorizeURL: (input: {
    readonly state: string
    readonly nonce: string
    readonly codeChallenge: string
  }) => Effect.Effect<string, ProviderUnavailableError>
  readonly exchange: (input: {
    readonly code: string
    readonly codeVerifier: string
    readonly nonce: string
  }) => Effect.Effect<Profile, ProviderUnavailableError>
}

type Discovery = {
  readonly issuer: string
  readonly authorization_endpoint: string
  readonly token_endpoint: string
  readonly jwks_uri: string
}

const DEFAULT_SCOPES = ["openid", "profile", "email"]

/**
 * OpenID Connect code flow for the web app this server serves: the browser gets redirected, so the session
 * cookie is first-party. Desktop and remote clients keep signing in with a token or pairing link.
 */
export function makeOidcProvider(options: OidcOptions): OidcProvider {
  const issuer = options.issuer.replace(/\/+$/, "")
  const protocol = new URL(issuer).protocol
  if (protocol !== "https:" && !(protocol === "http:" && options.insecure === true))
    throw new Error("auth.oidc.issuer must use https unless insecure is set")

  const unavailable = (reason: string) => new ProviderUnavailableError({ provider: "oidc", reason })
  let discovered: Promise<Discovery> | undefined
  const discover = () => {
    discovered ??= fetch(`${issuer}/.well-known/openid-configuration`)
      .then(async (response) => {
        if (!response.ok) throw new Error(`discovery answered HTTP ${response.status}`)
        const value = (await response.json()) as Discovery
        if (value.issuer !== issuer) throw new Error("discovery issuer does not match the configured issuer")
        return value
      })
      .catch((cause) => {
        // A failed discovery is retried on the next sign-in instead of being cached for the process lifetime.
        discovered = undefined
        throw cause
      })
    return discovered
  }

  return {
    authorizeURL: (input) =>
      Effect.tryPromise({
        try: async () => {
          const discovery = await discover()
          const url = new URL(discovery.authorization_endpoint)
          url.searchParams.set("response_type", "code")
          url.searchParams.set("client_id", options.clientID)
          url.searchParams.set("redirect_uri", options.redirectURL)
          url.searchParams.set("scope", [...(options.scopes ?? DEFAULT_SCOPES)].join(" "))
          url.searchParams.set("state", input.state)
          url.searchParams.set("nonce", input.nonce)
          url.searchParams.set("code_challenge", input.codeChallenge)
          url.searchParams.set("code_challenge_method", "S256")
          return url.toString()
        },
        catch: (cause) => unavailable(cause instanceof Error ? cause.message : String(cause)),
      }),
    exchange: (input) =>
      Effect.tryPromise({
        try: async () => {
          const discovery = await discover()
          const body = new URLSearchParams({
            grant_type: "authorization_code",
            code: input.code,
            redirect_uri: options.redirectURL,
            client_id: options.clientID,
            code_verifier: input.codeVerifier,
          })
          if (options.clientSecret !== undefined) body.set("client_secret", options.clientSecret)
          const response = await fetch(discovery.token_endpoint, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
            body,
          })
          if (!response.ok) throw new Error(`token endpoint answered HTTP ${response.status}`)
          const tokens = (await response.json()) as { id_token?: unknown }
          if (typeof tokens.id_token !== "string") throw new Error("token response carries no id_token")

          const { createRemoteJWKSet, jwtVerify } = await import("jose")
          const { payload } = await jwtVerify(tokens.id_token, createRemoteJWKSet(new URL(discovery.jwks_uri)), {
            issuer,
            audience: options.clientID,
            clockTolerance: 60,
          })
          if (payload.nonce !== input.nonce) throw new Error("id_token nonce does not match the sign-in")
          const subject = typeof payload.sub === "string" && payload.sub !== "" ? payload.sub : undefined
          if (subject === undefined) throw new Error("id_token carries no subject")
          const claim = (name: string) => {
            const value = payload[name]
            return typeof value === "string" && value !== "" ? value : undefined
          }
          const username = claim(options.usernameClaim ?? "preferred_username") ?? claim("email") ?? subject
          const displayName = claim("name")
          const email = claim("email")
          const profile: Profile = {
            method: "oidc",
            externalID: subject,
            username,
            ...(displayName !== undefined ? { displayName } : {}),
            ...(email !== undefined ? { email } : {}),
          }
          return profile
        },
        catch: (cause) => unavailable(cause instanceof Error ? cause.message : String(cause)),
      }),
  }
}
