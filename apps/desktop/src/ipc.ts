import type { DesktopFileActions } from '@deepseek-ai/dsh-client-ui-file-actions/types'
/** Typed preload operations exposed only by the Electron shell. */

export type { DesktopChannelState, DesktopChannelChangeResult } from '@deepseek-ai/dsh-client-ui-settings-general/types'
import type { DesktopChannelBridge, DesktopChannelState } from '@deepseek-ai/dsh-client-ui-settings-general/types'
import type { DesktopKeyboardApi, DesktopShortcutsApi } from '@deepseek-ai/dsh-client-shortcuts/protocol'
import type { IpcMainInvokeEvent } from 'electron'
import type { DesktopBrowserBridge } from '@deepseek-ai/dsh-client-ui-sidebar-browser/types'
import type { DesktopFileDrag } from '@deepseek-ai/dsh-util-file-drag'
import type { SharedTextureClientExport } from '@deepseek-ai/dsh-shared-texture/types'
import type { DesktopHubConfig, ResolvedDesktopHubConfig } from './cloud-hub-config.ts'
import type { DirectAttachRequest, DirectAttachSessionHandle } from './direct-attach.ts'
import type { DirectAttachScope } from './direct-attach-worker.ts'
import type { LocalDshdStatus } from './local-dshd-status.ts'

/** IPC channel names kept private to the desktop application bundle. */
export const DESKTOP_IPC = {
  fileSave: 'dsh-desktop:file-save',
  clipboardImageRead: 'dsh-desktop:clipboard-image-read',
  shortcutsInput: 'dsh-desktop:shortcuts-input',
  shortcutsCloseWindow: 'dsh-desktop:shortcuts-close-window',
  shortcutsGet: 'dsh-desktop:shortcuts-get',
  shortcutsEdit: 'dsh-desktop:shortcuts-edit',
  shortcutsChanged: 'dsh-desktop:shortcuts-changed',
  shortcutsRecording: 'dsh-desktop:shortcuts-recording',
  boot: 'dsh-desktop:boot',
  enterWorkspace: 'dsh-desktop:enter-workspace',
  onboardingActive: 'dsh-desktop:onboarding-active',
  onboardingApiKey: 'dsh-desktop:onboarding-api-key',
  bootFailed: 'dsh-desktop:boot-failed',
  browserAcquire: 'dsh-desktop:browser-acquire',
  browserRelease: 'dsh-desktop:browser-release',
  browserOpenRequested: 'dsh-desktop:browser-open-requested',
  directoryPick: 'dsh-desktop:directory-pick',
  fileDragPrepare: 'dsh-desktop:file-drag-prepare',
  fileDragCancel: 'dsh-desktop:file-drag-cancel',
  fileDragStart: 'dsh-desktop:file-drag-start',
  fileDragRelease: 'dsh-desktop:file-drag-release',
  localeBootstrap: 'dsh-desktop:locale-bootstrap',
  localeChanged: 'dsh-desktop:locale-changed',
  updatesChannelGet: 'dsh-desktop:updates-channel-get',
  updatesChannelSet: 'dsh-desktop:updates-channel-set',
  updatesChannelUnlock: 'dsh-desktop:updates-channel-unlock',
  updatesChannelChanged: 'dsh-desktop:updates-channel-changed',
  updatesStatus: 'dsh-desktop:updates-status',
  updatesOpen: 'dsh-desktop:updates-open',
  updatesPresentation: 'dsh-desktop:updates-presentation',
  nativeThemeSet: 'dsh-desktop:native-theme-set',
  windowFullscreen: 'dsh-desktop:window-fullscreen',
  windowsAppearance: 'dsh-desktop:windows-appearance',
  linuxMaximized: 'dsh-desktop:linux-maximized',
  linuxCaption: 'dsh-desktop:linux-caption',
  windowsMenu: 'dsh-desktop:windows-menu',
  terminalSelectAll: 'dsh-desktop:terminal-select-all',
  sharedTexture: 'dsh-desktop:shared-texture',
  sharedTextureImported: 'dsh-desktop:shared-texture-imported',
  sharedTextureReleased: 'dsh-desktop:shared-texture-released',
  cloudHubConfigGet: 'dsh-desktop:cloud-hub-config-get',
  cloudHubConfigSet: 'dsh-desktop:cloud-hub-config-set',
  localDshdStatus: 'dsh-desktop:local-dshd-status',
  directAttachOpen: 'dsh-desktop:direct-attach-open',
  directAttachClose: 'dsh-desktop:direct-attach-close',
  directAttachRevokeEpoch: 'dsh-desktop:direct-attach-revoke-epoch',
  directAttachPort: 'dsh:direct-attach-port',
} as const

/** Desktop release update state rendered by desktop-owned UI. */
export type DesktopUpdatePreparationFailureKind = 'stop-failed' | 'tasks-unavailable' | 'fullscreen-timeout'

export interface DesktopUpdateState {
  readonly phase: 'idle' | 'checking' | 'available' | 'downloading' | 'verifying' | 'installing' | 'ready' | 'error'
  readonly version?: string
  readonly message?: string
  /** Main-owned diagnostics without subprocess output or credentials; hidden until expanded. */
  readonly technicalDetails?: string
  readonly percent?: number
  readonly failedOperation?: 'check' | 'download' | 'install' | 'configuration'
  /** Main-owned preparation cause; UI wording is selected by the active locale. */
  readonly preparationFailure?: DesktopUpdatePreparationFailureKind
  /** Current filesystem failure, independent of previous cache cleanup attempts. */
  readonly downloadFailure?: 'space' | 'permission' | 'busy'
}

/** Classified failure copy selected by the Web locale without exposing raw updater diagnostics. */
export type DesktopUpdateFailureKind =
  | 'configuration'
  | 'check'
  | 'check-network'
  | 'download'
  | 'download-network'
  | 'download-space'
  | 'download-permission'
  | 'download-busy'
  | 'install'
  | 'install-network'
  | 'stop-failed'
  | 'tasks-unavailable'
  | 'fullscreen-timeout'

/** Semantic status content; actions open main-process confirmation dialogs only. */
export interface DesktopUpdatePresentation {
  readonly phase: DesktopUpdateState['phase']
  readonly version?: string
  readonly percent?: number
  readonly failure?: DesktopUpdateFailureKind
  readonly configurationError?: DesktopChannelState['error']
}

/** Metadata delivered alongside a transferred direct-attach `MessagePort` to the renderer. */
export interface DirectAttachPortEventMeta {
  /** Direct-attach session identifier. */
  readonly sessionId: string
  /** Bound Hub ticket identifier. */
  readonly ticketId: string
  /** Target local machine identifier. */
  readonly machineId: string
  /** Scoped PTY or workspace-file authorization target. */
  readonly scope: DirectAttachScope
  /** Local `dshd` Unix `0600` socket path. */
  readonly socketPath: string
  /** Ticket expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
}

/** Preload bridge exposing Thin Cloud Hub mode configuration and local `dshd` daemon health. */
export interface DesktopCloudHubBridge {
  /** Read active Desktop Hub mode (`local` or `cloud-hub`) and configured URL. */
  getConfig(): Promise<ResolvedDesktopHubConfig>
  /** Persist Desktop Hub mode configuration (`local` or `cloud-hub` + `hubUrl`). */
  setConfig(config: DesktopHubConfig): Promise<DesktopHubConfig>
  /** Probe local `dshd` daemon socket/PID/status and 0ms direct-attach readiness. */
  getLocalDaemonStatus(): Promise<LocalDshdStatus>
}

/** Preload bridge opening 0ms `MessagePort` direct-attach tunnels to the local `dshd` daemon. */
export interface DesktopDirectAttachBridge {
  /** Open a local 0ms direct-attach bridge using a Hub-signed `DirectAttachTicket`. */
  open(request: DirectAttachRequest): Promise<DirectAttachSessionHandle>
  /** Close an active direct-attach session by `sessionId`. */
  close(sessionId: string): Promise<boolean>
  /** Revoke all local direct-attach tunnels minted under an `authEpoch` below `minAuthEpoch`. */
  revokeAuthEpoch(minAuthEpoch: number): Promise<number>
  /** Subscribe to transferred `MessagePort` deliveries on `dsh:direct-attach-port`. */
  onPort(listener: (meta: DirectAttachPortEventMeta, port: MessagePort) => void): () => void
}

/** Product documents cannot supply update versions, package URLs, or installation authorization. */
export interface DshDesktopProductApi {
  readonly fileActions: DesktopFileActions
  readonly protocolVersion: 1
  readonly browser: DesktopBrowserBridge
  readonly fileDrag: DesktopFileDrag
  readonly keyboard: DesktopKeyboardApi
  readonly shortcuts: DesktopShortcutsApi
  /**
   * Textures the Desktop Host presents in this window; see {@link SharedTextureClientExport}. Desktop-internal: frame
   * forwarding consumes it for the document's whole life, so plugins use frame forwarding instead.
   */
  readonly textures: SharedTextureClientExport
  readonly cloudHub: DesktopCloudHubBridge
  readonly directAttach: DesktopDirectAttachBridge
  readonly updates: {
    readonly channels: DesktopChannelBridge
    status(): Promise<DesktopUpdatePresentation>
    open(): Promise<void>
    subscribe(listener: (state: DesktopUpdatePresentation) => void): () => void
  }
}

/** Scheme of Desktop-owned application documents. */
export const SCHEME = 'dsh-app'

/**
 * Reject IPC outside the allowed Desktop document origins.
 * @param event - IPC caller whose frame URL supplies the origin.
 * @param hostnames - Desktop document hosts allowed for this operation.
 */
export function assertDesktopSender(event: IpcMainInvokeEvent, hostnames: readonly string[]): void {
  const senderFrame = event.senderFrame
  if (senderFrame === null) throw new Error('dsh desktop: rejected IPC without a sender frame')
  const url = new URL(senderFrame.url)
  if (url.protocol !== `${SCHEME}:` || !hostnames.includes(url.hostname)) {
    throw new Error('dsh desktop: rejected IPC from an unowned renderer')
  }
}

/**
 * Reject IPC outside either the Desktop application scheme or an explicitly configured Cloud Hub origin.
 * @param event - IPC caller whose frame URL supplies the origin.
 * @param hostnames - Desktop document hosts allowed under `dsh-app://`.
 * @param cloudHubOrigin - Optional active Cloud Hub origin authorized in Thin Cloud Hub mode.
 */
export function assertDesktopOrCloudHubSender(
  event: IpcMainInvokeEvent,
  hostnames: readonly string[],
  cloudHubOrigin?: string,
): void {
  const senderFrame = event.senderFrame
  if (senderFrame === null) throw new Error('dsh desktop: rejected IPC without a sender frame')
  const url = new URL(senderFrame.url)
  if (url.protocol === `${SCHEME}:` && hostnames.includes(url.hostname)) return
  if (cloudHubOrigin !== undefined && url.origin === cloudHubOrigin) return
  throw new Error('dsh desktop: rejected IPC from an unowned renderer')
}
