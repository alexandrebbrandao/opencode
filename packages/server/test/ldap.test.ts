import { describe, expect, test } from "bun:test"
import { Effect } from "effect"
import { escapeFilter, makeLdapProvider, type Directory } from "@opencode/server/auth/ldap"

const entry = {
  dn: "uid=ada,ou=people,dc=example,dc=com",
  attributes: { uid: "ada", cn: "Ada Lovelace", mail: "ada@example.com" },
}

function directory(overrides: Partial<Directory> & { readonly searches?: string[] } = {}): Directory {
  return {
    search: (filter) => {
      overrides.searches?.push(filter)
      return Effect.succeed([entry])
    },
    bind: () => Effect.succeed("ok"),
    ...overrides,
  }
}

const options = { url: "ldaps://ldap.example.com", baseDN: "dc=example,dc=com" }

describe("LDAP provider", () => {
  test("escapes the submitted username so it cannot widen the search filter", async () => {
    const searches: string[] = []
    const provider = makeLdapProvider(options, directory({ searches }))
    await Effect.runPromise(provider.verify("*)(uid=*", "secret"))
    expect(searches).toEqual(["(uid=\\2a\\29\\28uid=\\2a)"])
    expect(escapeFilter("a\\b\0")).toBe("a\\5cb\\00")
  })

  test("returns the proved profile when the directory accepts the password", async () => {
    const provider = makeLdapProvider(options, directory())
    expect(await Effect.runPromise(provider.verify("ada", "secret"))).toEqual({
      method: "ldap",
      externalID: entry.dn,
      username: "ada",
      displayName: "Ada Lovelace",
      email: "ada@example.com",
    })
  })

  test("rejects the password when the bind is refused", async () => {
    const provider = makeLdapProvider(options, directory({ bind: () => Effect.succeed("invalid") }))
    expect(await Effect.runPromise(provider.verify("ada", "wrong"))).toBeUndefined()
  })

  test("never binds an empty password, which many directories accept anonymously", async () => {
    const binds: string[] = []
    const provider = makeLdapProvider(
      options,
      directory({
        bind: (dn) => {
          binds.push(dn)
          return Effect.succeed("ok")
        },
      }),
    )
    expect(await Effect.runPromise(provider.verify("ada", ""))).toBeUndefined()
    expect(binds).toEqual([])
  })

  test("refuses a filter that does not select by the submitted username", () => {
    expect(() => makeLdapProvider({ ...options, userFilter: "(objectClass=person)" })).toThrow("{username}")
  })
})
