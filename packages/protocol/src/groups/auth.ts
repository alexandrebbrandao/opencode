import { Schema } from "effect"
import { HttpApiEndpoint, OpenApi } from "effect/http-api"
import { ConflictError, InvalidRequestError, ServiceUnavailableError, UnauthorizedError } from "../errors.js"

const EXPERIMENTAL = "Experimental: may change without notice."

const annotations = (identifier: string, summary: string, description: string) =>
  OpenApi.annotations({
    identifier: `experimental.auth.${identifier}`,
    summary,
    description: `${description} ${EXPERIMENTAL}`,
    transform: (operation) => ({ ...operation, tags: ["experimental"] }),
  })

export const Credentials = Schema.Struct({
  username: Schema.String,
  password: Schema.String,
  // Which identity checks the password. Omitted, the server picks the only enabled password method, or local.
  method: Schema.optional(Schema.Literals(["local", "ldap"])),
}).annotate({ identifier: "AuthCredentials" })
export type Credentials = typeof Credentials.Type

export const Session = Schema.Struct({
  token: Schema.String,
}).annotate({ identifier: "AuthSession" })
export type Session = typeof Session.Type

export const AUTH_REGISTER_PATH = "/api/experimental/auth/register"
export const AUTH_LOGIN_PATH = "/api/experimental/auth/login"
export const AUTH_OIDC_START_PATH = "/api/experimental/auth/oidc/start"
export const AUTH_OIDC_CALLBACK_PATH = "/api/experimental/auth/oidc/callback"

// Sign-in routes must stay reachable without credentials, wherever the request is gated before dispatch.
const SIGN_IN_PATHS = new Set([AUTH_REGISTER_PATH, AUTH_LOGIN_PATH, AUTH_OIDC_START_PATH, AUTH_OIDC_CALLBACK_PATH])

export function isSignInURL(url: URL) {
  return SIGN_IN_PATHS.has(url.pathname)
}

/** `auth.*` in the `server.experimental` group. */
export const AuthEndpoints = [
  HttpApiEndpoint.post("auth.register", AUTH_REGISTER_PATH, {
    payload: Credentials,
    success: Session,
    error: [InvalidRequestError, ConflictError, ServiceUnavailableError],
  }).annotateMerge(
    annotations(
      "register",
      "Register a local account",
      "Create a local account from a username and password, sign in, and return a session token.",
    ),
  ),
  HttpApiEndpoint.post("auth.login", AUTH_LOGIN_PATH, {
    payload: Credentials,
    success: Session,
    error: [InvalidRequestError, UnauthorizedError, ServiceUnavailableError],
  }).annotateMerge(
    annotations(
      "login",
      "Sign in to a server account",
      "Verify a username and password against the enabled identity and return a session token.",
    ),
  ),
  HttpApiEndpoint.get("auth.oidc.start", AUTH_OIDC_START_PATH, {
    success: Session,
    error: [ServiceUnavailableError],
  }).annotateMerge(
    annotations(
      "oidc.start",
      "Start OpenID Connect sign-in",
      "Redirect the browser to the configured OpenID Connect provider to begin sign-in.",
    ),
  ),
  HttpApiEndpoint.get("auth.oidc.callback", AUTH_OIDC_CALLBACK_PATH, {
    query: {
      code: Schema.optional(Schema.String),
      state: Schema.optional(Schema.String),
      error: Schema.optional(Schema.String),
    },
    success: Session,
    error: [UnauthorizedError, ServiceUnavailableError],
  }).annotateMerge(
    annotations(
      "oidc.callback",
      "Finish OpenID Connect sign-in",
      "Finish sign-in at the configured provider, set a session cookie, and redirect the browser to the app.",
    ),
  ),
]
