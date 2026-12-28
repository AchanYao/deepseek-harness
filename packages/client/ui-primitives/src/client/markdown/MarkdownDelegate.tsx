/** Consumer-owned navigation for Markdown links. */
import { createContext, useContext, useImperativeHandle, useMemo } from 'react'
import type { HTMLAttributes, ReactNode, RefObject } from 'react'
import { rangeToMarkdown } from './range-to-markdown.ts'
import type { FileDragActions } from '../file-drag-actions.ts'
import type { ImageLightboxLabels } from '../ImageLightbox.tsx'

/**
 * Handle one sanitized absolute HTTP(S) URL selected from Markdown.
 * @param href - destination URL.
 */
export type MarkdownExternalLinkHandler = (href: string) => void

/** Explicit object and viewport coordinates from the element owning a context gesture. */
export type MarkdownMenuTarget =
  | { kind: 'file'; path: string; line?: number }
  | { kind: 'url'; url: string }
  | { kind: 'image'; url: string; path?: string; name?: string; mediaType?: string }

/** One Markdown code fence whose language is final, as {@link MarkdownDelegate.renderCode} receives it. */
export interface MarkdownDelegateFenceInfo {
  /**
   * The info string's language word, cut at its first character outside
   * letters, digits, `_`, and `-`, then lowercased (`c++` yields `c`).
   */
  readonly lang: string
  /** The fence body without its closing newline. */
  readonly code: string
  /** The surrounding document is still streaming, so `code` may still change. */
  readonly streaming: boolean
  /** The info string after the language word, as the author wrote it; absent when the fence names only a language. */
  readonly meta?: string | undefined
  /**
   * Document typography variant when non-default (`'compact'` in secondary containers such as reasoning blocks);
   * omitted for the default `'body'` variant.
   */
  readonly variant?: 'body' | 'compact' | undefined
}

/** Markdown inline node origin passed to {@link MarkdownDelegate.renderInline}. */
export type MarkdownDelegateInlineSource = 'text' | 'inlineCode'

/** One settled Markdown text or inline-code node offered to {@link MarkdownDelegate.renderInline}. */
export interface MarkdownDelegateInlineInfo {
  /** Plain text value or normalized inline-code value. */
  readonly text: string
  /** Whether `text` originated in plain text or inline code. */
  readonly source: MarkdownDelegateInlineSource
  /** Whether the surrounding document is still streaming. */
  readonly streaming: boolean
}

/** Navigation capabilities supplied by the nearest Markdown owner. */
export interface MarkdownDelegate {
  /** Open an object menu without executing its normal activation. */
  readonly getTriggerProps?: ((target: MarkdownMenuTarget) => Pick<HTMLAttributes<HTMLElement>, 'onContextMenu' | 'onKeyDown' | 'tabIndex'>) | undefined
  /**
   * Image previews for decoded local paths in this owner's workspace. The renderer
   * appends a per-mount `load` query parameter to `api/file` route URLs.
   */
  readonly fileImages?: {
    fileDrag: FileDragActions
    resolve: (path: string) => string | undefined
    resourceAddress?: ((path: string) => string) | undefined
    labels: ImageLightboxLabels & { open: string; loading: string; failed: string }
  } | undefined
  /** Ordinary HTTP(S) activation; absent handlers retain native anchor behavior. */
  readonly openExternalLink?: MarkdownExternalLinkHandler | undefined
  /**
   * Open a decoded local destination from settled Markdown; absent handlers leave plain text.
   * @param path - Absolute or workspace-relative file path.
   * @param options - First line to reveal when the destination specifies a line or range.
   */
  readonly openFile?: ((path: string, options?: { line?: number }) => void) | undefined
  /**
   * Render one fence whose language is final: it has a language and content.
   * Absent, the document renders fences with its built-in code and math blocks;
   * present, the owner renders every such fence, including `diff` and `math`.
   * @param fence - language, body, and streaming state.
   * @returns the rendered block.
   */
  readonly renderCode?: ((fence: MarkdownDelegateFenceInfo) => ReactNode) | undefined
  /**
   * Render one settled Markdown text or inline-code node, or return `undefined` to keep default Markdown output.
   * Absent or while streaming, plain text and inline code render unchanged.
   * @param info - node text, origin (`text` or `inlineCode`), and streaming state.
   * @returns replacement React content, or `undefined` to preserve default rendering.
   */
  readonly renderInline?: ((info: MarkdownDelegateInlineInfo) => ReactNode | undefined) | undefined
}

const DEFAULT_DELEGATE: MarkdownDelegate = { renderInline: undefined }

const MarkdownDelegateContext = createContext<MarkdownDelegate>(DEFAULT_DELEGATE)

/** Props for one Markdown navigation scope. */
export interface MarkdownDelegateProviderProps extends MarkdownDelegate {
  readonly children: ReactNode
  /** Read a validated range in a single text source as Markdown while this provider is mounted. */
  readonly selectionRef?: RefObject<{
    /** Return null for an empty range or one outside the source. */
    readonly readText: (source: HTMLElement, range: Range) => string | null
  } | null> | undefined
}

/**
 * Scope Markdown navigation without threading callbacks through renderers.
 * Nested providers replace the enclosing capabilities. Handler changes reach cached links.
 * @param props - Child tree, link handlers, fence renderer and optional selection reader ref.
 * @returns the scoped child tree.
 */
export function MarkdownDelegateProvider({
  children,
  selectionRef,
  openExternalLink,
  openFile,
  fileImages,
  getTriggerProps,
  renderCode,
  renderInline,
}: MarkdownDelegateProviderProps): ReactNode {
  useImperativeHandle(selectionRef, () => ({ readText: rangeToMarkdown }), [])
  const delegate = useMemo(
    () => ({ openExternalLink, openFile, fileImages, getTriggerProps, renderCode, renderInline }),
    [openExternalLink, openFile, fileImages, getTriggerProps, renderCode, renderInline],
  )
  return (
    <MarkdownDelegateContext.Provider value={delegate}>
      {children}
    </MarkdownDelegateContext.Provider>
  )
}

/**
 * Read the nearest Markdown navigation capabilities.
 * @returns Owner callbacks, or an empty delegate outside a provider.
 */
export function useMarkdownDelegate(): MarkdownDelegate {
  return useContext(MarkdownDelegateContext)
}
