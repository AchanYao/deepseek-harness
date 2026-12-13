/** Unified data model and declarative chain/Factory contracts for Chat event notices. */
import type { ReactNode } from 'react'
import type { SessionTarget } from '@deepseek-ai/dsh-api-session-controller/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { SubagentAddress } from '@deepseek-ai/dsh-subagent/client'
import type { StateDotState, TagTone } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { KnownContextForm } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type { ContextMessageNode } from './snapshot.ts'

/** Placement role of an event notice in the Chat transcript. */
export type EventNoticeRole = 'turn-trigger' | 'context'

/** Shared icon vocabulary for event notices and plugin extensions. */
export type EventNoticeIcon =
  | 'agent'
  | 'catalog'
  | 'context'
  | 'continue'
  | 'github'
  | 'goal'
  | 'instructions'
  | 'job'
  | 'notice'
  | 'plugin'
  | 'recall'
  | 'request'
  | 'schedule'
  | 'snapshot'
  | 'subagent'
  | 'team'
  | 'tools'
  | 'webhook'

/** Direct session / right-sidebar navigation target attached to a notice. */
export interface EventNoticeTarget {
  /** Target Session identity (e.g. settled subagent or message sender). */
  readonly sessionId: SessionId
  /** Parent Session identity when opening a subagent chat; defaults to the viewed Session. */
  readonly parentSessionId?: SessionId | undefined
  /** Subagent routing mode when known; absent or external targets open as plain sessions. */
  readonly subagentMode?: SubagentAddress['mode'] | undefined
  /** Human-readable target label for tooltips and accessible action names. */
  readonly label?: string | undefined
  /** Prefer opening in the right sidebar split pane when clicking the header direct button. */
  readonly preferAside?: boolean | undefined
}

/** One compact metadata item rendered above the reading body. */
export interface EventNoticeMetadataItem {
  readonly label: string
  readonly value: string
  /** Optional session target to make the metadata value clickable. */
  readonly target?: EventNoticeTarget | undefined
}

/** Declarative extra action button rendered inside host event-notice chrome. */
export interface EventNoticeAction {
  readonly id: string
  readonly label: string
  readonly icon?: EventNoticeIcon | undefined
  readonly onClick: () => void
  /** Placement: collapsed bar (`header`), expanded toolbar (`toolbar`), or `both`. */
  readonly placement?: 'header' | 'toolbar' | 'both' | undefined
}

/** Controlled Turn-resettable disclosure handle shared with notice renderers. */
export interface EventNoticeDisclosure {
  readonly expanded: boolean
  readonly setExpanded: (open: boolean) => void
  readonly toggle: () => void
}

/** Normalized presentation model shared by built-in parsers and plugin chain contributors. */
export interface EventNoticeModel {
  /** Durable `source.kind` string, or null when absent/unstructured. */
  readonly sourceKind: string | null
  /** Leading semantic status dot; when present, leads the collapsed bar in place of the icon. */
  readonly stateDot?: StateDotState | undefined
  /** Fallback category icon when `stateDot` is absent, and modal/header glyph. */
  readonly icon: EventNoticeIcon
  /** Compact manual-continuation receipt (single non-expandable line). */
  readonly compact?: true | undefined
  /** Primary entity or human-readable localized source name. */
  readonly entity: string
  /** Optional concise semantic status badge label (e.g. completed / failed / stopped). */
  readonly statusLabel?: string | undefined
  /** Palette tone for the semantic status Tag. */
  readonly statusTone?: TagTone | undefined
  /** Protocol-stripped single-line summary shown after the dot separator when collapsed. */
  readonly summary?: string | undefined
  /** Event timestamp in epoch milliseconds; shown on turn triggers and optional on context notices. */
  readonly time?: number | undefined
  /** Cleaned reading-view Markdown text with protocol frames stripped and JSON prompts unescaped. */
  readonly markdown?: string | undefined
  /** Localized card receipts and their original answer anchors, when recorded. */
  readonly cardUpdates?: readonly {
    readonly heading: string
    readonly lines: readonly string[]
    readonly cardId: string | null
    readonly turn: number | null
  }[]
  /** Verbatim raw model-facing text preserved for copy-raw and raw-view inspection. */
  readonly rawText: string
  /** Whether the cleaned reading view differs from the verbatim raw text. */
  readonly hasReadableView?: boolean | undefined
  /** Optional structured metadata pills displayed above the expanded reading view. */
  readonly metadata?: readonly EventNoticeMetadataItem[] | undefined
  /** Optional direct navigation target (right sidebar and/or session jump). */
  readonly target?: EventNoticeTarget | undefined
  /** Whether the row can expand; defaults to true unless compact or single tool update. */
  readonly expandable?: boolean | undefined
  /** Rendered durable context form marker (`data-context-form`), or null for opaque. */
  readonly renderedForm?: KnownContextForm | null | undefined
  /** Optional explicit accessible label override for the row toggle button. */
  readonly ariaLabel?: string | undefined
}

/**
 * Host navigation capabilities injected into the event-notice Host and Shell Factories.
 * Plugins reusing `'conversation.chat.event-notice.shell'` inherit these automatically.
 */
export interface EventNoticeNavigationInjected {
  /** Switch the main workspace view to a Session or Subagent address. */
  openSession: (target: SessionTarget) => void
  /** Open a child subagent conversation in the right sidebar split pane. */
  openChildAside: (address: SubagentAddress) => void
  /** Open any Session conversation in the right sidebar split pane. */
  openSessionAside: (sessionId: SessionId) => void
}

/**
 * Owner currency of the `'conversation.chat.event-notice'` chain slot.
 *
 * Selectors inspect `owner.node.source` (e.g. `source.kind`) and `owner.role` purely
 * and return a non-null match payload to claim the notice; the elected component
 * receives that payload as `matched` and may call
 * `renderFactorySlot('conversation.chat.event-notice.shell', { ... })` to reuse the
 * host's Scheme-1 bar, HoverCard preview, in-place disclosure, Modal, and actions.
 */
export interface EventNoticeChainOwnerProps {
  /** Whether this event opened a Turn (`turn-trigger`) or was injected into history (`context`). */
  readonly role: EventNoticeRole
  /** Durable `ContextMessageNode` payload (`seq`, `time`, `content`, `source`, `producer`, `form`). */
  readonly node: ContextMessageNode
  /** Host-normalized default model produced by the built-in first-class parsers. */
  readonly defaultModel: EventNoticeModel
  /** Turn-resettable disclosure handle from the owning Chat seat (`useDisclosure()`). */
  readonly disclosure: EventNoticeDisclosure
  /** True when rendered inside a same-turn aggregated batch container. */
  readonly inBatch?: boolean | undefined
}

/** Input props for the `'conversation.chat.event-notice.host'` internal dispatch Factory. */
export interface EventNoticeHostInput {
  readonly role: EventNoticeRole
  readonly node: ContextMessageNode
  readonly disclosure?: EventNoticeDisclosure | undefined
  readonly inBatch?: boolean | undefined
}

/**
 * Input props for the reusable `'conversation.chat.event-notice.shell'` Factory.
 * Chain plugins call `renderFactorySlot('conversation.chat.event-notice.shell', input)`
 * to supply parsed fields, custom expanded content, hover previews, or extra actions
 * while reusing the exact host event-notice bar and reading/raw/modal chrome.
 */
export interface EventNoticeShellInput {
  readonly role: EventNoticeRole
  readonly node: ContextMessageNode
  readonly model: EventNoticeModel
  readonly disclosure?: EventNoticeDisclosure | undefined
  /** Optional custom reading-view body; Raw view still displays the verbatim model-facing text. */
  readonly body?: ReactNode
  /** Optional custom desktop HoverCard preview body; defaults to a 6–8 line rendered excerpt. */
  readonly hoverPreview?: ReactNode
  /** Optional extra controls rendered on the collapsed bar beside the direct/expand icons. */
  readonly headerActions?: ReactNode
  /** Optional extra controls rendered in the expanded panel toolbar. */
  readonly expandedActions?: ReactNode
  /** Optional declarative actions rendered with native host chrome. */
  readonly actions?: readonly EventNoticeAction[] | undefined
  /** True when rendered inside a same-turn aggregated batch container. */
  readonly inBatch?: boolean | undefined
}
