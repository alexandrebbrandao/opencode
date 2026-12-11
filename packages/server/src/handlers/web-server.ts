import { ProjectImport } from "@opencode/core/project-import"
import { WebServer } from "@opencode/core/web-server"
import { InvalidRequestError } from "@opencode/protocol/errors"
import { Effect } from "effect"
import { HttpApiBuilder, HttpApiSchema } from "effect/http-api"
import { Api } from "../api"
import { response } from "../location"

export const WebServerHandler = HttpApiBuilder.group(Api, "server.experimental.webServer", (handlers) =>
  Effect.gen(function* () {
    return handlers
      .handle("webServer.detect", () =>
        Effect.gen(function* () {
          const webServer = yield* WebServer.Service
          return yield* response(webServer.detect().pipe(mapError))
        }),
      )
      .handle("webServer.list", () =>
        Effect.gen(function* () {
          const webServer = yield* WebServer.Service
          return yield* response(webServer.list().pipe(mapError))
        }),
      )
      .handle("webServer.start", (ctx) =>
        Effect.gen(function* () {
          const webServer = yield* WebServer.Service
          return yield* response(webServer.start(ctx.payload.script).pipe(mapError))
        }),
      )
      .handle("webServer.output", (ctx) =>
        Effect.gen(function* () {
          const webServer = yield* WebServer.Service
          return yield* response(webServer.output(ctx.params.id, ctx.query).pipe(mapError))
        }),
      )
      .handle("webServer.stop", (ctx) =>
        Effect.gen(function* () {
          const webServer = yield* WebServer.Service
          yield* webServer.stop(ctx.params.id).pipe(mapError)
          return HttpApiSchema.NoContent.make()
        }),
      )
      .handle("webServer.clone", (ctx) =>
        Effect.gen(function* () {
          const importer = yield* ProjectImport.Service
          return yield* importer.clone(ctx.payload.remote, ctx.payload.directory).pipe(mapError)
        }),
      )
      .handle("webServer.unzip", (ctx) =>
        Effect.gen(function* () {
          const importer = yield* ProjectImport.Service
          return yield* importer.unzip(ctx.payload, ctx.query.directory).pipe(mapError)
        }),
      )
  }),
)

function mapError<A>(effect: Effect.Effect<A, WebServer.Error | ProjectImport.Error>) {
  return effect.pipe(Effect.mapError((error) => new InvalidRequestError({ message: error.message })))
}
