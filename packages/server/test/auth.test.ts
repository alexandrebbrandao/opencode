import { expect, test } from "bun:test"
import { ServerAuth } from "@opencode/server/auth"
import { Option, Redacted } from "effect"

const config: ServerAuth.Info = { password: Option.some("secret"), username: "opencode", methods: ["password"] }

test("accepts only the fixed opencode username", () => {
  expect(ServerAuth.authorized({ username: "opencode", password: Redacted.make("secret") }, config)).toBe(true)
  expect(ServerAuth.authorized({ username: "custom", password: Redacted.make("secret") }, config)).toBe(false)
})

test("session tokens expire, resist tampering, and are revoked by changing the password", () => {
  const now = Date.now()
  const token = ServerAuth.issueSession(config, now)
  if (!token) throw new Error("Expected a session token")
  expect(ServerAuth.verifySession(token, config, now)).toBe(true)
  expect(ServerAuth.authorized({ username: "opencode", password: Redacted.make(token) }, config)).toBe(true)
  expect(ServerAuth.verifySession(token, config, now + ServerAuth.SESSION_TTL_SECONDS * 1000)).toBe(false)
  expect(ServerAuth.verifySession(`${token}x`, config, now)).toBe(false)
  const parts = token.split(".")
  expect(ServerAuth.verifySession(`${Number(parts[0]) + 1}.${parts[1]}`, config, now)).toBe(false)
  expect(ServerAuth.verifySession(token, { ...config, password: Option.some("rotated") }, now)).toBe(false)
  expect(ServerAuth.issueSession({ ...config, password: Option.none() })).toBeUndefined()
})

test("required is true with any identity method, even without a password", () => {
  expect(ServerAuth.required({ ...config, password: Option.none(), methods: ["local"] })).toBe(true)
  expect(ServerAuth.required({ ...config, password: Option.some(""), methods: ["ldap"] })).toBe(true)
  expect(ServerAuth.required({ ...config, password: Option.none(), methods: ["oidc"] })).toBe(true)
  expect(ServerAuth.required({ ...config, password: Option.none(), methods: [] })).toBe(false)
})

test("distinguishes identity methods from the shared password", () => {
  expect(ServerAuth.identityEnabled({ ...config, methods: ["password"] })).toBe(false)
  expect(ServerAuth.identityEnabled({ ...config, methods: ["local"] })).toBe(true)
  expect(ServerAuth.localEnabled({ ...config, methods: ["local", "ldap"] })).toBe(true)
  expect(ServerAuth.ldapEnabled({ ...config, methods: ["local", "ldap"] })).toBe(true)
  expect(ServerAuth.oidcEnabled({ ...config, methods: ["oidc"] })).toBe(true)
})

test("boots with the methods the configuration enables", () => {
  const ldap = { url: "ldaps://directory.example.com", baseDN: "dc=example,dc=com" }
  const oidc = { issuer: "https://id.example.com", clientID: "opencode", redirectURL: "https://server.example.com/cb" }
  expect(ServerAuth.methodsRequested({ auth: { local: true, ldap, oidc } })).toEqual(["local", "ldap", "oidc"])
  // `local: false` keeps the channel default from adding local accounts to a directory-only server.
  expect(ServerAuth.methodsRequested({ auth: { local: false, ldap } })).toEqual(["ldap"])
  expect(ServerAuth.methodsRequested({ auth: { local: false } })).toEqual([])
})
