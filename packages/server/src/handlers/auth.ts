import { KV } from "@opencode/core/kv"
import { OauthLoopback } from "@opencode/core/oauth/loopback"
import { ServerIdentity } from "@opencode/core/server-identity"
import {
  ConflictError,
  InvalidRequestError,
  ServiceUnavailableError,
  UnauthorizedError,
} from "@opencode/protocol/errors"
import { Duration, Effect } from "effect"
import { HttpServerRequest, HttpServerResponse } from "effect/http"
import { ServerAuth } from "../auth"
import { makeLdapProvider } from "../auth/ldap"
import { makeOidcProvider } from "../auth/oidc"

const OIDC_STATE_PREFIX = "auth.oidc."
const OIDC_STATE_TTL_MS = 10 * 60 * 1000

type OidcState = { readonly nonce: string; readonly verifier: string; readonly expiresAt: number }

function decodeState(value: KV.Value | undefined): OidcState | undefined {
  if (typeof value !== "object" || value === null) return
  const { nonce, verifier, expiresAt } = value as Record<string, unknown>
  if (typeof nonce !== "string" || typeof verifier !== "string" || typeof expiresAt !== "number") return
  return { nonce, verifier, expiresAt }
}

/** `auth.*` in the `server.experimental` group. */
export const makeAuth = Effect.gen(function* () {
  const identity = yield* ServerIdentity.Service
  const auth = yield* ServerAuth.Config
  const kv = yield* KV.Service
  const ldap = auth.ldap === undefined ? undefined : makeLdapProvider(auth.ldap)
  const oidc = auth.oidc === undefined ? undefined : makeOidcProvider(auth.oidc)

  const signIn = (token: string, request: HttpServerRequest.HttpServerRequest) =>
    // The cookie lets browser navigations through without re-sending the token; API clients keep using it
    // as their Basic password.
    HttpServerResponse.jsonUnsafe({ token }).pipe(
      HttpServerResponse.setCookieUnsafe(ServerAuth.sessionCookieName(request.headers.host), token, {
        path: "/",
        httpOnly: true,
        sameSite: "lax",
        maxAge: Duration.seconds(ServerAuth.SESSION_TTL_SECONDS),
      }),
    )

  const issue = (userID: ServerIdentity.UserID, method: ServerIdentity.SessionMethod) =>
    identity.issue({
      userID,
      method,
      expiresAt: new Date(Date.now() + ServerAuth.SESSION_TTL_SECONDS * 1000),
    })

  const unavailable = (service: string, message: string) =>
    Effect.fail(new ServiceUnavailableError({ message, service }))

  const requireLocal = () =>
    ServerAuth.localEnabled(auth) ? Effect.void : unavailable("auth", "Local accounts are not enabled on this server")

  const requireOidc = () => (oidc === undefined ? unavailable("oidc", "OpenID Connect is not enabled") : Effect.void)

  // The sign-in form picks a method; omitted, prefer local accounts, then the directory.
  const passwordMethod = (requested: "local" | "ldap" | undefined) =>
    requested ?? (ServerAuth.localEnabled(auth) ? "local" : ServerAuth.ldapEnabled(auth) ? "ldap" : "local")

  return {
    register: (payload: { readonly username: string; readonly password: string }) =>
      Effect.gen(function* () {
        yield* requireLocal()
        const request = yield* HttpServerRequest.HttpServerRequest
        const user = yield* identity.register(payload).pipe(
          Effect.catchTag("ServerIdentity.UsernameTakenError", (error) =>
            Effect.fail(new ConflictError({ message: error.message, resource: "username" })),
          ),
          Effect.catchTag("ServerIdentity.InvalidRegisterInputError", (error) =>
            Effect.fail(new InvalidRequestError({ message: error.message })),
          ),
        )
        const { token } = yield* issue(user.id, "password")
        return signIn(token, request)
      }),
    login: (payload: { readonly username: string; readonly password: string; readonly method?: "local" | "ldap" }) =>
      Effect.gen(function* () {
        const request = yield* HttpServerRequest.HttpServerRequest
        const method = passwordMethod(payload.method)
        if (method === "local") {
          yield* requireLocal()
          const user = yield* identity.authenticate(payload).pipe(
            Effect.catchTag("ServerIdentity.InvalidCredentialsError", () =>
              // Never accept the shared password, so rejected credentials advertise the same methods the
              // authorization middleware does on the routes it guards.
              Effect.fail(
                new UnauthorizedError({ message: "Invalid username or password", methods: [...auth.methods] }),
              ),
            ),
            Effect.catchTag("ServerIdentity.AttemptLockedError", (error) =>
              Effect.fail(new InvalidRequestError({ message: error.message })),
            ),
          )
          const { token } = yield* issue(user.id, "password")
          return signIn(token, request)
        }
        if (ldap === undefined) return yield* unavailable("ldap", "LDAP is not enabled on this server")
        const user = yield* identity
          .authenticateExternal({
            method: "ldap",
            username: payload.username,
            verify: ldap.verify(payload.username, payload.password),
          })
          .pipe(
            Effect.catchTag("ServerIdentity.InvalidCredentialsError", () =>
              Effect.fail(
                new UnauthorizedError({ message: "Invalid username or password", methods: [...auth.methods] }),
              ),
            ),
            Effect.catchTag("ServerIdentity.AttemptLockedError", (error) =>
              Effect.fail(new InvalidRequestError({ message: error.message })),
            ),
            Effect.catchTag("ServerIdentity.ProviderUnavailableError", (error) => unavailable("ldap", error.message)),
          )
        const { token } = yield* issue(user.id, "ldap")
        return signIn(token, request)
      }),
    oidcStart: () =>
      Effect.gen(function* () {
        yield* requireOidc()
        const provider = oidc!
        const state = randomToken()
        const nonce = randomToken()
        const { verifier, challenge } = yield* OauthLoopback.pkce()
        yield* kv.set(`${OIDC_STATE_PREFIX}${state}`, { nonce, verifier, expiresAt: Date.now() + OIDC_STATE_TTL_MS })
        const url = yield* provider
          .authorizeURL({ state, nonce, codeChallenge: challenge })
          .pipe(
            Effect.catchTag("ServerIdentity.ProviderUnavailableError", (error) => unavailable("oidc", error.message)),
          )
        return HttpServerResponse.redirect(url)
      }),
    oidcCallback: (query: { readonly code?: string; readonly state?: string; readonly error?: string }) =>
      Effect.gen(function* () {
        yield* requireOidc()
        const request = yield* HttpServerRequest.HttpServerRequest
        if (query.error !== undefined || query.code === undefined || query.state === undefined)
          return HttpServerResponse.redirect("/")
        const provider = oidc!
        const pending = decodeState(yield* kv.get(`${OIDC_STATE_PREFIX}${query.state}`))
        yield* kv.remove(`${OIDC_STATE_PREFIX}${query.state}`)
        if (pending === undefined || pending.expiresAt < Date.now())
          return yield* new UnauthorizedError({ message: "This sign-in expired or was already used" })
        const profile = yield* provider
          .exchange({ code: query.code, codeVerifier: pending.verifier, nonce: pending.nonce })
          .pipe(
            Effect.catchTag("ServerIdentity.ProviderUnavailableError", (error) => unavailable("oidc", error.message)),
          )
        const user = yield* identity.provision(profile).pipe(
          Effect.catchTag("ServerIdentity.InvalidCredentialsError", () =>
            Effect.fail(new UnauthorizedError({ message: "This account is not allowed to sign in" })),
          ),
          Effect.catchTag("ServerIdentity.ProviderUnavailableError", (error) => unavailable("oidc", error.message)),
        )
        const { token } = yield* issue(user.id, "oidc")
        return HttpServerResponse.redirect("/").pipe(
          HttpServerResponse.setCookieUnsafe(ServerAuth.sessionCookieName(request.headers.host), token, {
            path: "/",
            httpOnly: true,
            sameSite: "lax",
            maxAge: Duration.seconds(ServerAuth.SESSION_TTL_SECONDS),
          }),
        )
      }),
  }
})

function randomToken() {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url")
}
