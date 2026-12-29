/**
 * Serves public assets with conditional caching. Render the index for the admitted Peer without caching
 * it. HTTP requests require browser authentication and in-process callers supply the Peer.
 * `frontendStatic.readManifest` serves the web app manifest for the login plugin's public route.
 * @see [What the server enforces](../README.md#what-the-server-enforces)
 * @module @deepseek-ai/dsh-host-frontend-static
 */

import { createHash } from 'node:crypto'
import { readFile, stat } from 'node:fs/promises'
import { dirname, extname, join, normalize, resolve, sep } from 'node:path'
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type { PeerScope } from '@deepseek-ai/dsh-client-connection'
import type {} from '@deepseek-ai/dsh-host-webserver'

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Dist reader for the web app manifest. Present while frontend-static is mounted. */
    frontendStatic: {
      /**
       * Read `manifest.webmanifest` from the dist root.
       * @param request - the inbound request; only its method and signal are honored.
       * @returns the manifest response, or 404 when the file is absent.
       */
      readManifest(request: Request): Promise<Response>
    }
  }
}

/** Stable Cordis plugin name. */
export const name = 'frontend-static'

/** Services required before the authenticated fallback seat can be claimed. */
export const inject = ['webServer', 'connection']

/** Plugin config: the dist anchor. */
export interface Config {
  /** Absolute path of index.html inside the dist root. */
  distIndex: string
}

export const Config: z<Config> = z.object({
  distIndex: z.string().required(),
})

const HTML_MIME = 'text/html; charset=utf-8'

const MIME: Record<string, string> = {
  '.html': HTML_MIME,
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  // Launchers require an image Content-Type for the install icons.
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.map': 'application/json',
  '.webmanifest': 'application/manifest+json',
  // The packed VFS image. Served as its own bytes, never as a Content-Encoding:
  // the worker inflates the body itself, and a transport-level encoding would
  // leave it inflating an already-decoded archive.
  '.gz': 'application/gzip',
}

const STATIC_MISS_CODES: ReadonlySet<string | undefined> = new Set([
  'ENOENT',
  'EISDIR',
  'ENOTDIR',
])

const MAX_ETAG_CACHE_ENTRIES = 512
const IMMUTABLE_CACHE_CONTROL = 'private, max-age=31536000, immutable'
/** Vite content-hashed bundle assets emitted directly under `/assets/<name>-<hash>.<ext>`. */
const HASHED_ASSET_RE = /^\/assets\/[^/]+-[A-Za-z0-9_-]{8,}\.[A-Za-z0-9]+$/

interface CachedEtagEntry {
  readonly mtimeMs: number
  readonly size: number
  readonly etag: string
}

function readCachedEtag(
  cache: Map<string, CachedEtagEntry>,
  target: string,
  mtimeMs: number,
  size: number,
): string | undefined {
  const hit = cache.get(target)
  if (hit === undefined || hit.mtimeMs !== mtimeMs || hit.size !== size) return undefined
  cache.delete(target)
  cache.set(target, hit)
  return hit.etag
}

function writeCachedEtag(
  cache: Map<string, CachedEtagEntry>,
  target: string,
  entry: CachedEtagEntry,
): void {
  cache.delete(target)
  cache.set(target, entry)
  while (cache.size > MAX_ETAG_CACHE_ENTRIES) {
    const oldest = cache.keys().next().value
    if (oldest === undefined) break
    cache.delete(oldest)
  }
}

/** A Response body that is `bytes` itself, without the copy a buffer body gets. */
function bytesBody(bytes: Uint8Array): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes)
      controller.close()
    },
  })
}

/**
 * Answer one GET or HEAD dist request; the webserver answers any other method
 * with 405 before a resource runs. A malformed percent-escape or a filesystem
 * failure other than a missing or non-file target rejects.
 * @param request - the request; only its method and URL path are read.
 * @param distRoot - absolute dist root directory (resolved by the caller).
 * @param distIndex - absolute path of index.html inside distRoot.
 * @param renderIndex - present for index requests to turn the raw index.html
 * into the served document; omitted for ordinary static files.
 * @returns the dist response; a HEAD response carries the GET status and
 * headers without a body. A file other than the index carries
 * `cache-control: no-cache` and a weak ETag from a SHA-1 of its bytes, and a
 * request whose `If-None-Match` equals that ETag receives an empty 304.
 */
async function serveStatic(
  request: Request, distRoot: string, distIndex: string,
  etagCache: Map<string, CachedEtagEntry>,
  renderIndex?: (html: string) => string,
): Promise<Response> {
  const target = resolve(normalize(join(distRoot, decodeURIComponent(new URL(request.url).pathname))))
  // Traversal rejection: the target must be distRoot itself (`/`) or stay under
  // it. `sep`, not '/': resolve() emits backslash paths on Windows, where a '/'
  // suffix would reject every legitimate subpath as traversal.
  if (target !== distRoot && !target.startsWith(distRoot + sep)) return new Response(null, { status: 403 })
  let body: string | Uint8Array<ArrayBuffer>
  let headers: Record<string, string>
  try {
    if (renderIndex !== undefined) {
      const html = await readFile(distIndex, 'utf8')
      request.signal.throwIfAborted()
      body = renderIndex(html)
      headers = { 'content-type': HTML_MIME }
    } else {
      const info = await stat(target)
      if (!info.isFile()) return new Response(null, { status: 404 })
      const relPath = `/${target.slice(distRoot.length + 1).replaceAll('\\', '/')}`
      const cacheControl = HASHED_ASSET_RE.test(relPath) ? IMMUTABLE_CACHE_CONTROL : 'no-cache'
      const ifNoneMatch = request.headers.get('if-none-match')
      let etag = readCachedEtag(etagCache, target, info.mtimeMs, info.size)
      if (etag !== undefined) {
        const cache = { 'cache-control': cacheControl, etag }
        if (ifNoneMatch === etag) return new Response(null, { status: 304, headers: cache })
        if (request.method === 'HEAD') {
          return new Response(null, {
            status: 200,
            headers: { 'content-type': MIME[extname(target)] ?? 'application/octet-stream', ...cache },
          })
        }
      }
      body = await readFile(target)
      if (etag === undefined) {
        // Weak: gzip changes the transferred bytes.
        etag = `W/"${createHash('sha1').update(body).digest('base64url')}"`
        if (body.byteLength === info.size) {
          writeCachedEtag(etagCache, target, { mtimeMs: info.mtimeMs, size: info.size, etag })
        }
      }
      const cache = { 'cache-control': cacheControl, etag }
      if (ifNoneMatch === etag) return new Response(null, { status: 304, headers: cache })
      headers = { 'content-type': MIME[extname(target)] ?? 'application/octet-stream', ...cache }
    }
  } catch (error) {
    // Only absent or non-file targets are 404; other filesystem failures reach
    // the caller, which the webserver answers with 400 over HTTP.
    if (!STATIC_MISS_CODES.has((error as NodeJS.ErrnoException).code)) throw error
    return new Response(null, { status: 404 })
  }
  if (request.method === 'HEAD') return new Response(null, { status: 200, headers })
  return new Response(typeof body === 'string' ? body : bytesBody(body), { status: 200, headers })
}

/**
 * Claim the webserver fallback seat with a resource serving the dist.
 * @param ctx - plugin context carrying the webServer and connection services.
 * @param config - validated {@link Config}.
 */
export function apply(ctx: Context, config: Config): void {
  const distIndex = config.distIndex
  const distRoot = dirname(distIndex)
  const etagCache = new Map<string, CachedEtagEntry>()
  ctx.provide('frontendStatic', {
    readManifest(request) {
      const current = new URL(request.url)
      const manifestUrl = new URL('/manifest.webmanifest', current.origin)
      return serveStatic(new Request(manifestUrl, {
        method: request.method,
        headers: request.headers,
        signal: request.signal,
      }), distRoot, distIndex, etagCache)
    },
  })
  ctx.effect(() => {
    const dispose = ctx.webServer.registerFallback({
      auth: 'required',
      resource: (request, peer) => {
        request.signal.throwIfAborted()
        const target = resolve(normalize(join(distRoot, decodeURIComponent(new URL(request.url).pathname))))
        if (target !== distRoot && target !== distIndex) return serveStatic(request, distRoot, distIndex, etagCache)
        // WebServer admits every index request before invoking this resource.
        const pagePeer = peer as PeerScope
        const render = (html: string): string => {
          request.signal.throwIfAborted()
          pagePeer.signal.throwIfAborted()
          return ctx.webServer.renderIndex(html, pagePeer)
            .replace(/<head(?:\s[^>]*)?>/i, open => `${open}<base href="./">`)
        }
        return serveStatic(request, distRoot, distIndex, etagCache, render)
      },
    })
    return () => {
      etagCache.clear()
      dispose()
    }
  }, 'frontend-static: fallback seat')
}
