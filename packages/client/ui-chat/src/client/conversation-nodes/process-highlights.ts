import { createSnapshotStore } from '@deepseek-ai/dsh-client-store'
import type { ToolCallBlock, ToolResultNode } from '@deepseek-ai/dsh-client-ui-conversation/client'
import { diffTotals, type DiffHunk } from '@deepseek-ai/dsh-client-ui-primitives/client'
import { abbreviateHomePath, relativizeToCwd } from '@deepseek-ai/dsh-util-workspace-path'
import { isRunningTool } from '../contract/chat-nodes.ts'
import type {
  ChatToolHighlights, NodeHighlightExtractor, ProcessHighlight, ProcessHighlightExtractOptions,
  ProcessHighlightIcon, ProcessHighlightNode, ProcessHighlightNodeKind, ProcessHighlightSource,
  ToolHighlightExtractor,
} from '../contract/process-highlights.ts'
import { isSubagentDelegationTool } from '../contract/turn-process.ts'
import { MAX_TOOL_CALL_TREE_DEPTH } from '../model/tool-call-tree.ts'
import type { ChatFlowSlotProps } from '../contract/slots.ts'
import { recoveredToolFailures } from './tool-recovery.ts'

interface HighlightOptions extends ProcessHighlightExtractOptions {
  readonly t: ChatFlowSlotProps['t']
}

const MAX_EXTRACTOR_RESULTS_PER_CALL = 4
const MAX_HIGHLIGHTS_TOTAL = 16
const MAX_DETAIL_ITEMS = 5
const FILE_MUTATION_TOOLS = new Set(['write', 'edit', 'apply_patch'])
const SCHEDULE_WRITE_TOOLS = new Set(['schedule_create', 'schedule_edit', 'schedule_update', 'schedule_delete'])
const IM_SEND_TOOLS = new Set(['im_send', 'im_reply', 'im_send_file'])
const TERMINAL_WRITE_TOOLS = new Set(['terminal_open', 'terminal_send', 'terminal_signal', 'terminal_close'])
const PLUGIN_WRITE_ACTIONS = new Set(['install', 'remove', 'enable', 'disable'])
const SHELL_TOOLS = new Set(['bash', 'pwsh'])
const SILENT_CONTEXT_KINDS = new Set([
  'agent-instructions',
  'skill-catalog',
  'skill-invocation',
  'runtime-context',
  'session-reference',
  'working-directory',
  'ptc-mode',
  'tool-registry',
  'compact-checkpoint',
])
const GH_WRITE_SUBCOMMANDS: Readonly<Record<string, ReadonlySet<string>>> = {
  pr: new Set(['create', 'merge', 'close', 'reopen', 'review', 'edit', 'comment', 'ready']),
  issue: new Set(['create', 'close', 'reopen', 'edit', 'comment']),
  release: new Set(['create', 'delete', 'edit']),
}
const SSH_VALUE_FLAGS = new Set(['-b', '-c', '-D', '-E', '-e', '-F', '-I', '-i', '-J', '-L', '-l', '-m', '-O', '-o', '-p', '-Q', '-R', '-S', '-W', '-w'])
const GIT_VALUE_FLAGS = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env'])
const RETRY_SIGNIFICANT_DELAY_MS = 5000

interface ExtractorEntry {
  readonly toolName: string
  readonly extractor: ToolHighlightExtractor
}

interface NodeExtractorEntry {
  readonly nodeKind: ProcessHighlightNodeKind | '*'
  readonly extractor: NodeHighlightExtractor
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function nonEmptyString(value: unknown): string {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : ''
}

function clipLabel(text: string, maxChars = 20): string {
  const clean = text.replace(/\s+/gu, ' ').trim()
  if (clean.length <= maxChars) return clean
  return `${clean.slice(0, maxChars - 1).trimEnd()}…`
}

function firstNonEmptyLine(text: string): string {
  for (const line of text.split(/\r?\n/u)) {
    const trimmed = line.trim()
    if (trimmed !== '') return trimmed
  }
  return ''
}

function toolResultText(node: ToolResultNode): string {
  const parts: string[] = []
  for (const item of node.content) {
    if (item.type === 'text' && item.text !== '') parts.push(item.text)
  }
  return parts.join('\n')
}

function contextContentText(content: readonly { readonly type: string; readonly text?: string }[]): string {
  const parts: string[] = []
  for (const item of content) {
    if (item.type === 'text' && typeof item.text === 'string' && item.text !== '') parts.push(item.text)
  }
  return parts.join('\n')
}

function basenameOf(rawPath: string): string {
  const normalized = rawPath.replace(/\\/gu, '/').replace(/\/+$/u, '')
  const index = normalized.lastIndexOf('/')
  return index === -1 ? normalized : normalized.slice(index + 1) || normalized
}

function displayPath(rawPath: string, cwd?: string, home?: string): string {
  return abbreviateHomePath(relativizeToCwd(rawPath, cwd), home)
}

function diffHunksFromMeta(meta: unknown): DiffHunk[] {
  if (!isPlainRecord(meta) || !Array.isArray(meta.diffs)) return []
  const hunks: DiffHunk[] = []
  for (const entry of meta.diffs) {
    if (!isPlainRecord(entry)) continue
    const oldText = entry.oldText
    const newText = entry.newText
    const hasOld = typeof oldText === 'string'
    const hasNew = typeof newText === 'string'
    if (!hasOld && !hasNew) continue
    if (oldText !== null && oldText !== undefined && !hasOld) continue
    if (newText !== undefined && !hasNew) continue
    hunks.push({
      path: nonEmptyString(entry.path),
      oldText: typeof oldText === 'string' ? oldText : null,
      newText: typeof newText === 'string' ? newText : '',
    })
  }
  return hunks
}

function diffPathsFromHunks(hunks: readonly DiffHunk[]): string[] {
  const paths: string[] = []
  const seen = new Set<string>()
  for (const hunk of hunks) {
    if (hunk.path !== '' && !seen.has(hunk.path)) {
      seen.add(hunk.path)
      paths.push(hunk.path)
    }
  }
  return paths
}

function writeFallbackHunk(block: ToolResultNode, paths: readonly string[]): DiffHunk | null {
  const meta = isPlainRecord(block.meta) ? block.meta : undefined
  if (meta?.diffOmitted !== undefined) return null
  const content = block.args.text('content')
  if (content === undefined) return null
  const path = paths[0] ?? nonEmptyString(meta?.path)
  return { path, oldText: null, newText: content }
}

function parsePatchPaths(patchText: string): string[] {
  const paths: string[] = []
  const seen = new Set<string>()
  for (const match of patchText.matchAll(/^\*{3} (?:Add|Update|Delete) File: (.+)$/gmu)) {
    const raw = match[1]?.trim() ?? ''
    if (raw !== '' && !seen.has(raw)) {
      seen.add(raw)
      paths.push(raw)
    }
  }
  return paths
}

function filePathsFromTool(
  toolName: string,
  block: ToolResultNode,
  metaHunks: readonly DiffHunk[],
): string[] {
  const fromDiffs = diffPathsFromHunks(metaHunks)
  if (fromDiffs.length > 0) return fromDiffs
  const meta = isPlainRecord(block.meta) ? block.meta : undefined
  const metaPath = nonEmptyString(meta?.path)
  if (metaPath !== '') return [metaPath]
  const piFile = isPlainRecord(meta?.piFile) ? nonEmptyString(meta.piFile.path) : ''
  if (piFile !== '') return [piFile]
  const args = block.args
  const direct = nonEmptyString(args.text('path')) || nonEmptyString(args.text('file_path'))
  if (direct !== '') return [direct]
  if (toolName === 'apply_patch') {
    const rawPatch = args.text('patch') ?? args.text('input') ?? ''
    if (rawPatch !== '') return parsePatchPaths(rawPatch)
  }
  return []
}

function shortToolName(toolName: string, locale: 'zh' | 'en'): string {
  const zhMap: Record<string, string> = {
    read: '读取',
    write: '写入',
    edit: '编辑',
    apply_patch: '补丁',
    bash: '命令',
    pwsh: '命令',
    grep: '搜索',
    glob: '查找',
    codemode: '脚本',
    run_code: '代码',
    web_search: '网页搜索',
    web_fetch: '网页读取',
    github_fetch: 'GitHub',
    paseo_sync: 'Paseo',
    subagent: '子智能体',
    spawn_teammate: '队友',
    send_message: '发信',
    session_send_message: '跨会话发信',
    interrupt_agent: '中断代理',
    schedule_create: '创建定时',
    schedule_edit: '修改定时',
    schedule_delete: '删除定时',
    branch_switcher: '切分支',
    herdr: 'Herdr',
    cos_dispatch: '派发任务',
    cos_desk_send: '跨台发信',
    cos_memorial: '奏折',
    cos_wiki: 'Wiki',
    cos_steer: '干预执行',
    cos_shift: '换班',
    dsh_propose: '提请决策',
    dsh_notify: '提醒',
    dsh_act: '受控动作',
    plugin_manager: '插件管理',
    ask_user_question: '提问',
    exit_plan_mode: '计划审批',
  }
  const enMap: Record<string, string> = {
    read: 'Read',
    write: 'Write',
    edit: 'Edit',
    apply_patch: 'Patch',
    bash: 'Shell',
    pwsh: 'Shell',
    grep: 'Search',
    glob: 'Find',
    codemode: 'Script',
    run_code: 'Code',
    web_search: 'Web search',
    web_fetch: 'Web fetch',
    github_fetch: 'GitHub',
    paseo_sync: 'Paseo',
    subagent: 'Subagent',
    spawn_teammate: 'Teammate',
    send_message: 'Message',
    session_send_message: 'Session message',
    interrupt_agent: 'Stop agent',
    schedule_create: 'Create schedule',
    schedule_edit: 'Edit schedule',
    schedule_delete: 'Delete schedule',
    branch_switcher: 'Switch branch',
    herdr: 'Herdr',
    cos_dispatch: 'Dispatch',
    cos_desk_send: 'Desk mail',
    cos_memorial: 'Memorial',
    cos_wiki: 'Wiki',
    cos_steer: 'Steer',
    cos_shift: 'Shift',
    dsh_propose: 'Proposal',
    dsh_notify: 'Notify',
    dsh_act: 'Action',
    plugin_manager: 'Plugin',
    ask_user_question: 'Question',
    exit_plan_mode: 'Plan',
  }
  const dict = locale === 'zh' ? zhMap : enMap
  return dict[toolName] ?? toolName
}

function isAutoReviewDenial(block: ToolResultNode): boolean {
  return block.error?.code === 'AUTO_REVIEW_DENIED' || block.error?.name === 'AutoReviewDeniedError'
}

/** Quote-aware split of shell command pipelines/chains into simple command segments. */
function splitShellSegments(command: string): string[] {
  const segments: string[] = []
  let current = ''
  let quote: '"' | '\'' | null = null
  let escaped = false
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i] ?? ''
    if (escaped) {
      current += ch
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== '\'') {
      current += ch
      escaped = true
      continue
    }
    if (quote !== null) {
      current += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === '\'' || ch === '"') {
      quote = ch
      current += ch
      continue
    }
    if (ch === ';' || ch === '\n' || ch === '|') {
      if (current.trim() !== '') segments.push(current.trim())
      current = ''
      if (ch === '|' && command[i + 1] === '|') i += 1
      continue
    }
    if (ch === '&' && command[i + 1] === '&') {
      if (current.trim() !== '') segments.push(current.trim())
      current = ''
      i += 1
      continue
    }
    current += ch
  }
  if (current.trim() !== '') segments.push(current.trim())
  return segments
}

/** Lightweight quote-preserving tokenizer for the leading tokens of one shell segment. */
function tokenizeShellSegment(segment: string, maxTokens = 16): string[] {
  const tokens: string[] = []
  let current = ''
  let quote: '"' | '\'' | null = null
  let escaped = false
  for (let i = 0; i < segment.length && tokens.length < maxTokens; i += 1) {
    const ch = segment[i] ?? ''
    if (escaped) {
      current += ch
      escaped = false
      continue
    }
    if (ch === '\\' && quote !== '\'') {
      escaped = true
      continue
    }
    if (quote !== null) {
      if (ch === quote) quote = null
      else current += ch
      continue
    }
    if (ch === '\'' || ch === '"') {
      quote = ch
      continue
    }
    if (/\s/u.test(ch)) {
      if (current !== '') {
        tokens.push(current)
        current = ''
      }
      continue
    }
    current += ch
  }
  if (current !== '' && tokens.length < maxTokens) tokens.push(current)
  return tokens
}

interface ShellActionMatch {
  readonly kind: 'git-write' | 'git-commit' | 'gh-write' | 'ssh'
  readonly dedupeKey: string
  readonly label: string
  readonly tone: 'accent' | 'neutral'
  readonly icon: ProcessHighlightIcon
  readonly priority: 1 | 2
}

function detectShellActions(command: string): ShellActionMatch[] {
  if (command.trim() === '') return []
  const matches: ShellActionMatch[] = []
  const segments = splitShellSegments(command)
  for (const segment of segments) {
    const tokens = tokenizeShellSegment(segment)
    let index = 0
    while (index < tokens.length) {
      const tok = tokens[index] ?? ''
      if (/^[A-Za-z_][A-Za-z0-9_]*=/u.test(tok) || tok === 'sudo' || tok === 'command' || tok === 'env' || tok === 'nohup' || tok === 'time') {
        index += 1
        continue
      }
      break
    }
    const bin = basenameOf(tokens[index] ?? '')
    if (bin === 'git') {
      let subIndex = index + 1
      while (subIndex < tokens.length) {
        const arg = tokens[subIndex] ?? ''
        if (GIT_VALUE_FLAGS.has(arg)) {
          subIndex += 2
          continue
        }
        if (arg.startsWith('-')) {
          subIndex += 1
          continue
        }
        break
      }
      const sub = tokens[subIndex] ?? ''
      const rest = tokens.slice(subIndex + 1)
      if (sub === 'push') {
        matches.push({ kind: 'git-write', dedupeKey: 'git:push', label: 'git push', tone: 'accent', icon: 'github', priority: 1 })
      } else if (sub === 'merge' || sub === 'rebase' || sub === 'cherry-pick' || sub === 'reset') {
        matches.push({ kind: 'git-write', dedupeKey: `git:${sub}`, label: `git ${sub}`, tone: 'accent', icon: 'github', priority: 1 })
      } else if (sub === 'commit') {
        matches.push({ kind: 'git-commit', dedupeKey: 'git:commit', label: 'git commit', tone: 'neutral', icon: 'github', priority: 1 })
      } else if (sub === 'switch' || sub === 'checkout') {
        if (!rest.includes('-h') && !rest.includes('--help')) {
          const branchArg = rest.find(item => !item.startsWith('-'))
          const label = branchArg !== undefined ? `${bin} ${sub} ${clipLabel(branchArg, 14)}` : `${bin} ${sub}`
          matches.push({ kind: 'git-write', dedupeKey: 'git:branch', label, tone: 'neutral', icon: 'github', priority: 1 })
        }
      } else if (sub === 'branch') {
        if (rest.some(item => item === '-d' || item === '-D' || item === '-m' || item === '-M' || item === '-c' || item === '-C')) {
          matches.push({ kind: 'git-write', dedupeKey: 'git:branch', label: 'git branch', tone: 'neutral', icon: 'github', priority: 1 })
        }
      } else if (sub === 'tag') {
        const isList = rest.length === 0 || rest.includes('-l') || rest.includes('--list')
        if (!isList) {
          matches.push({ kind: 'git-write', dedupeKey: 'git:tag', label: 'git tag', tone: 'neutral', icon: 'github', priority: 1 })
        }
      } else if (sub === 'stash') {
        const stashOp = rest[0] ?? 'push'
        if (stashOp !== 'list' && stashOp !== 'show') {
          matches.push({ kind: 'git-write', dedupeKey: 'git:stash', label: 'git stash', tone: 'neutral', icon: 'github', priority: 1 })
        }
      } else if (sub === 'apply' || sub === 'am') {
        matches.push({ kind: 'git-write', dedupeKey: 'git:apply', label: `git ${sub}`, tone: 'neutral', icon: 'github', priority: 1 })
      }
      continue
    }

    if (bin === 'gh') {
      const resource = tokens[index + 1] ?? ''
      const action = tokens[index + 2] ?? ''
      if (GH_WRITE_SUBCOMMANDS[resource]?.has(action)) {
        matches.push({
          kind: 'gh-write',
          dedupeKey: `gh:${resource}:${action}`,
          label: `gh ${resource} ${action}`,
          tone: 'accent',
          icon: 'github',
          priority: 1,
        })
      }
      continue
    }

    if (bin === 'ssh') {
      let argIndex = index + 1
      let host = ''
      while (argIndex < tokens.length) {
        const arg = tokens[argIndex] ?? ''
        if (SSH_VALUE_FLAGS.has(arg)) {
          argIndex += 2
          continue
        }
        if (arg.startsWith('-')) {
          argIndex += 1
          continue
        }
        host = arg
        break
      }
      if (host !== '') {
        const cleanHost = clipLabel(host.replace(/^[^@]+@/u, ''), 16)
        matches.push({
          kind: 'ssh',
          dedupeKey: `ssh:${cleanHost}`,
          label: `SSH ${cleanHost}`,
          tone: 'neutral',
          icon: 'terminal',
          priority: 2,
        })
      }
      continue
    }

    if (bin === 'scp' || bin === 'rsync') {
      const remoteArg = tokens.slice(index + 1).find((arg) => {
        if (arg.startsWith('-') || /^https?:\/\//iu.test(arg) || /^[A-Za-z]:\\/u.test(arg)) return false
        return /^(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]{2,}:/u.test(arg)
      })
      if (remoteArg !== undefined) {
        const rawHost = remoteArg.slice(0, remoteArg.indexOf(':')).replace(/^[^@]+@/u, '')
        const cleanHost = clipLabel(rawHost, 16)
        if (cleanHost !== '') {
          matches.push({
            kind: 'ssh',
            dedupeKey: `ssh:${cleanHost}`,
            label: `${bin.toUpperCase()} ${cleanHost}`,
            tone: 'neutral',
            icon: 'terminal',
            priority: 2,
          })
        }
      }
    }
  }
  return matches
}

function dshFsCommitHighlight(
  block: ToolResultNode,
  options: ProcessHighlightExtractOptions,
): { readonly highlight: ProcessHighlight; readonly pathKey: string } | null {
  if (!isPlainRecord(block.meta) || !isPlainRecord(block.meta.dshFsCommit)) return null
  const commit = block.meta.dshFsCommit
  const canonicalPath = nonEmptyString(commit.canonicalPath)
  const identifier = nonEmptyString(commit.identifier) || nonEmptyString(commit.id)
  const kind = nonEmptyString(commit.kind)
  const title = nonEmptyString(commit.title)
  const versionRaw = commit.version ?? commit.rev
  const version = typeof versionRaw === 'number' && Number.isInteger(versionRaw) ? `v${versionRaw}` : ''
  const isZh = options.locale === 'zh'
  let prefix = ''
  let icon: ProcessHighlightIcon = 'edit'
  if (kind === 'task' || kind === 'routine') {
    prefix = isZh ? '看板' : 'Board'
    icon = 'board'
  } else if (kind === 'memorial') {
    prefix = isZh ? '奏折' : 'Memorial'
    icon = 'board'
  } else if (kind === 'canvas') {
    prefix = isZh ? '画布' : 'Canvas'
    icon = 'edit'
  } else if (kind === 'role') {
    prefix = isZh ? '角色' : 'Role'
    icon = 'edit'
  } else if (kind === 'trigger' || kind === 'paseo') {
    prefix = 'Paseo'
    icon = 'sync'
  }
  const core = identifier || (canonicalPath !== '' ? basenameOf(canonicalPath) : '')
  if (core === '') return null
  const head = prefix !== '' && !core.startsWith(prefix) ? `${prefix} ${core}` : core
  const label = version !== '' ? `${head} · ${version}` : head
  const detailParts = [title, canonicalPath !== '' ? displayPath(canonicalPath, options.cwd, options.home) : ''].filter(Boolean)
  const dedupeId = identifier || canonicalPath
  const dedupeKey = kind === 'memorial' && dedupeId !== '' ? `memorial:${dedupeId}` : `dshfs:${dedupeId}`
  return {
    pathKey: canonicalPath,
    highlight: {
      id: `dshfs:${block.callId}`,
      dedupeKey,
      priority: 1,
      tone: 'accent',
      label,
      detail: detailParts.length > 0 ? detailParts.join(' · ') : undefined,
      callId: block.callId,
      icon,
      filePath: canonicalPath !== '' ? canonicalPath : undefined,
    },
  }
}

function isValidHighlight(value: unknown): value is ProcessHighlight {
  if (!isPlainRecord(value)) return false
  const priority = value.priority
  const tone = value.tone
  const hasCallId = typeof value.callId === 'string' && value.callId !== ''
  const hasNodeKey = typeof value.nodeKey === 'string' && value.nodeKey !== ''
  return typeof value.id === 'string' && value.id !== ''
    && typeof value.dedupeKey === 'string' && value.dedupeKey !== ''
    && typeof value.label === 'string' && value.label.trim() !== ''
    && (hasCallId || hasNodeKey)
    && (priority === 0 || priority === 1 || priority === 2 || priority === 3)
    && (tone === 'error' || tone === 'warning' || tone === 'accent' || tone === 'neutral')
}

function mergeHighlight(
  byDedupe: Map<string, ProcessHighlight>,
  item: ProcessHighlight,
  preferIncoming: boolean,
): void {
  const existing = byDedupe.get(item.dedupeKey)
  if (existing === undefined) {
    byDedupe.set(item.dedupeKey, item)
    return
  }
  if (item.priority < existing.priority) {
    byDedupe.set(item.dedupeKey, {
      ...item,
      detail: item.detail ?? existing.detail,
      filePath: item.filePath ?? existing.filePath,
      onActivate: item.onActivate ?? existing.onActivate,
    })
    return
  }
  if (item.priority === existing.priority && preferIncoming) {
    byDedupe.set(item.dedupeKey, {
      ...existing,
      ...item,
      detail: item.detail ?? existing.detail,
      filePath: item.filePath ?? existing.filePath,
      onActivate: item.onActivate ?? existing.onActivate,
    })
  }
}

function runNodeExtractors(
  node: ProcessHighlightNode,
  options: ProcessHighlightExtractOptions,
  nodeExtractors: readonly NodeExtractorEntry[],
  byDedupe: Map<string, ProcessHighlight>,
): number {
  if (nodeExtractors.length === 0) return 0
  let emitted = 0
  for (const entry of nodeExtractors) {
    if (entry.nodeKind !== '*' && entry.nodeKind !== node.kind) continue
    let produced: ReturnType<NodeHighlightExtractor>
    try {
      produced = entry.extractor({
        kind: node.kind,
        node,
        locale: options.locale,
        cwd: options.cwd,
        home: options.home,
      })
    } catch {
      continue
    }
    if (produced == null) continue
    const list = Array.isArray(produced) ? produced : [produced]
    for (const candidate of list) {
      if (emitted >= MAX_EXTRACTOR_RESULTS_PER_CALL) break
      if (!isValidHighlight(candidate)) continue
      emitted += 1
      mergeHighlight(byDedupe, candidate, true)
    }
  }
  return emitted
}

function extractNonToolHighlights(
  nodes: readonly ProcessHighlightNode[],
  turnEndReason: string | undefined,
  options: HighlightOptions,
  nodeExtractors: readonly NodeExtractorEntry[],
  byDedupe: Map<string, ProcessHighlight>,
  fallbackCallId: string,
): void {
  const isZh = options.locale === 'zh'
  let retryAttempts = 0
  let retryDelayMs = 0
  let retryRateLimited = false
  let firstRetryKey = ''
  const retryReasons: string[] = []
  const ctxSubagentFailed: { readonly key: string; readonly detail: string }[] = []
  const ctxSubagentDone: { readonly key: string; readonly detail: string }[] = []
  const ctxJobFailed: { readonly key: string; readonly detail: string }[] = []
  const ctxJobDone: { readonly key: string; readonly detail: string }[] = []
  const ctxMessages: { readonly key: string; readonly detail: string }[] = []

  for (const node of nodes) {
    const customCount = runNodeExtractors(node, options, nodeExtractors, byDedupe)
    if (customCount > 0) continue

    if (node.kind === 'model-retry') {
      if (firstRetryKey === '') firstRetryKey = node.key
      for (const attempt of node.data.attempts) {
        retryAttempts += 1
        if (typeof attempt.delayMs === 'number' && Number.isFinite(attempt.delayMs)) {
          retryDelayMs += attempt.delayMs
        }
        const code = attempt.failure.code
        const message = attempt.failure.message
        if (code === 'RATE_LIMIT' || /429|rate.?limit/iu.test(message)) {
          retryRateLimited = true
        }
        const line = firstNonEmptyLine(message) || code
        if (line !== '' && retryReasons.length < MAX_DETAIL_ITEMS) retryReasons.push(line)
      }
      continue
    }

    if (node.kind === 'compaction') {
      const data = node.data
      if (data.kind === 'compaction-progress') {
        if (data.status === 'interrupted' || (data.status === 'ended' && data.error !== undefined)) {
          mergeHighlight(byDedupe, {
            id: `compaction:${node.key}`,
            dedupeKey: 'builtin:compaction',
            priority: 0,
            tone: 'error',
            icon: 'compaction',
            label: isZh ? '压缩失败' : 'Compaction failed',
            detail: data.status === 'ended' ? data.error : undefined,
            nodeKey: node.key,
          }, false)
        }
      } else {
        mergeHighlight(byDedupe, {
          id: `compaction:${node.key}`,
          dedupeKey: 'builtin:compaction',
          priority: 3,
          tone: 'neutral',
          icon: 'compaction',
          label: isZh ? '已压缩上下文' : 'Compacted context',
          nodeKey: node.key,
        }, false)
      }
      continue
    }

    const data = node.data
    if (data.content.length > 0 && data.content.every(block => block.type === 'tool-addition' || block.type === 'tool-removal')) {
      continue
    }
    const source = isPlainRecord(data.source) ? data.source : null
    const kind = nonEmptyString(source?.kind)
    if (kind !== '' && SILENT_CONTEXT_KINDS.has(kind)) continue
    const summary = nonEmptyString(source?.summary) || firstNonEmptyLine(contextContentText(data.content))

    if (kind === 'subagent-settled') {
      const stopReason = nonEmptyString(source?.stopReason)
      const isFailure = stopReason !== '' && stopReason !== 'completed'
      if (isFailure) {
        ctxSubagentFailed.push({ key: node.key, detail: summary || stopReason })
      } else {
        ctxSubagentDone.push({ key: node.key, detail: summary })
      }
      continue
    }

    if (kind === 'tool-jobs') {
      const lowered = `${summary}\n${contextContentText(data.content)}`.toLowerCase()
      if (lowered.includes('failed') || lowered.includes('killed') || lowered.includes('aborted')) {
        ctxJobFailed.push({ key: node.key, detail: summary })
      } else {
        ctxJobDone.push({ key: node.key, detail: summary })
      }
      continue
    }

    if (kind === 'repeat-tool-reminder' || kind === 'cua-held-inputs') {
      mergeHighlight(byDedupe, {
        id: `guard:${node.key}`,
        dedupeKey: `ctx:guard:${kind}`,
        priority: 0,
        tone: 'warning',
        icon: 'warning',
        label: kind === 'repeat-tool-reminder'
          ? (isZh ? '重复调用提醒' : 'Repeat-call guard')
          : (isZh ? '输入被占用' : 'Held inputs'),
        detail: summary || undefined,
        nodeKey: node.key,
      }, false)
      continue
    }

    if (kind === 'agent-message' || kind === 'team-message' || kind === 'im' || data.form === 'relay') {
      ctxMessages.push({ key: node.key, detail: summary })
      continue
    }

    if (kind === 'action-cards') {
      mergeHighlight(byDedupe, {
        id: `ctx:${node.key}`,
        dedupeKey: 'ctx:action-cards',
        priority: 2,
        tone: 'neutral',
        icon: 'board',
        label: isZh ? '操作卡回执' : 'Action card update',
        detail: summary || undefined,
        nodeKey: node.key,
      }, false)
      continue
    }

    if (kind === 'schedule' || kind === 'webhook') {
      mergeHighlight(byDedupe, {
        id: `ctx:${node.key}`,
        dedupeKey: `ctx:${kind}`,
        priority: 2,
        tone: 'neutral',
        icon: kind === 'schedule' ? 'schedule' : 'bell',
        label: kind === 'schedule' ? (isZh ? '定时触发' : 'Schedule fired') : 'Webhook',
        detail: summary || undefined,
        nodeKey: node.key,
      }, false)
    }
  }

  if (turnEndReason === 'blocked' && !byDedupe.has('builtin:blocked')) {
    const anchorNodeKey = nodes[0]?.key
    mergeHighlight(byDedupe, {
      id: 'turn:blocked',
      dedupeKey: 'builtin:blocked',
      priority: 0,
      tone: 'error',
      icon: 'shield',
      label: isZh ? '已阻断' : 'Blocked',
      ...(anchorNodeKey !== undefined ? { nodeKey: anchorNodeKey } : fallbackCallId !== '' ? { callId: fallbackCallId } : { nodeKey: 'turn:blocked' }),
    }, false)
  }

  if (ctxSubagentFailed.length > 0) {
    const first = ctxSubagentFailed[0]
    if (first !== undefined) {
      mergeHighlight(byDedupe, {
        id: `ctx-suberr:${first.key}`,
        dedupeKey: 'ctx:subagent-error',
        priority: 0,
        tone: 'error',
        icon: 'agent',
        label: ctxSubagentFailed.length > 1
          ? (isZh ? `子代理异常 ×${ctxSubagentFailed.length}` : `Subagent errors ×${ctxSubagentFailed.length}`)
          : (isZh ? '子代理异常' : 'Subagent error'),
        detail: ctxSubagentFailed.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).filter(Boolean).join('\n') || undefined,
        nodeKey: first.key,
      }, false)
    }
  }

  if (ctxJobFailed.length > 0) {
    const first = ctxJobFailed[0]
    if (first !== undefined) {
      mergeHighlight(byDedupe, {
        id: `ctx-joberr:${first.key}`,
        dedupeKey: 'ctx:job-error',
        priority: 0,
        tone: 'error',
        icon: 'terminal',
        label: ctxJobFailed.length > 1
          ? (isZh ? `后台任务失败 ×${ctxJobFailed.length}` : `Jobs failed ×${ctxJobFailed.length}`)
          : (isZh ? '后台任务失败' : 'Job failed'),
        detail: ctxJobFailed.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).filter(Boolean).join('\n') || undefined,
        nodeKey: first.key,
      }, false)
    }
  }

  if (ctxSubagentDone.length > 0) {
    const first = ctxSubagentDone[0]
    if (first !== undefined) {
      mergeHighlight(byDedupe, {
        id: `ctx-subdone:${first.key}`,
        dedupeKey: 'ctx:subagent-done',
        priority: 2,
        tone: 'neutral',
        icon: 'agent',
        label: ctxSubagentDone.length > 1
          ? (isZh ? `子代理回报 ×${ctxSubagentDone.length}` : `Subagent reports ×${ctxSubagentDone.length}`)
          : (isZh ? '子代理回报' : 'Subagent report'),
        detail: ctxSubagentDone.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).filter(Boolean).join('\n') || undefined,
        nodeKey: first.key,
      }, false)
    }
  }

  if (ctxJobDone.length > 0) {
    const first = ctxJobDone[0]
    if (first !== undefined) {
      mergeHighlight(byDedupe, {
        id: `ctx-jobdone:${first.key}`,
        dedupeKey: 'ctx:job-done',
        priority: 2,
        tone: 'neutral',
        icon: 'terminal',
        label: ctxJobDone.length > 1
          ? (isZh ? `后台任务完成 ×${ctxJobDone.length}` : `Jobs done ×${ctxJobDone.length}`)
          : (isZh ? '后台任务完成' : 'Job done'),
        detail: ctxJobDone.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).filter(Boolean).join('\n') || undefined,
        nodeKey: first.key,
      }, false)
    }
  }

  if (ctxMessages.length > 0) {
    const first = ctxMessages[0]
    if (first !== undefined) {
      mergeHighlight(byDedupe, {
        id: `ctx-msg:${first.key}`,
        dedupeKey: 'ctx:messages',
        priority: 2,
        tone: 'neutral',
        icon: 'message',
        label: ctxMessages.length > 1
          ? (isZh ? `收到消息 ×${ctxMessages.length}` : `Messages ×${ctxMessages.length}`)
          : (isZh ? '收到消息' : 'Message received'),
        detail: ctxMessages.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).filter(Boolean).join('\n') || undefined,
        nodeKey: first.key,
      }, false)
    }
  }

  if (retryAttempts > 0 && firstRetryKey !== '') {
    const significant = retryAttempts >= 2 || retryRateLimited || retryDelayMs >= RETRY_SIGNIFICANT_DELAY_MS
    const label = options.t(retryRateLimited ? 'message.highlight.retryRateLimited' : 'message.highlight.retry', {
      count: retryAttempts,
    })
    mergeHighlight(byDedupe, {
      id: `retry:${firstRetryKey}`,
      dedupeKey: 'builtin:retry',
      priority: significant ? 2 : 3,
      tone: significant ? 'warning' : 'neutral',
      icon: 'retry',
      label,
      detail: retryReasons.length > 0 ? retryReasons.join('\n') : undefined,
      nodeKey: firstRetryKey,
    }, false)
  }
}

/**
 * Summarize tool calls, collapsed non-tool nodes, and Turn end state for collapsed Chat bars.
 * @param source - tool call trees, non-tool process nodes, and optional Turn end reason.
 * @param options - Chat translator, extractor locale, and optional directories for display paths.
 * @param extractors - additional tool-specific or wildcard extractors, in registration order.
 * @param nodeExtractors - additional non-tool node extractors, in registration order.
 * @returns up to 16 highlights in priority order, deduplicated by key, or an empty list if none apply.
 */
export function extractProcessHighlights(
  source: ProcessHighlightSource,
  options: HighlightOptions,
  extractors: readonly ExtractorEntry[] = [],
  nodeExtractors: readonly NodeExtractorEntry[] = [],
): readonly ProcessHighlight[] {
  const blocks = source.blocks ?? []
  const nodes = source.nodes ?? []
  const turnEndReason = source.turnEndReason
  if (blocks.length === 0 && nodes.length === 0 && turnEndReason !== 'blocked') return []

  const isZh = options.locale === 'zh'
  const seen = new Set<string>()
  const byDedupe = new Map<string, ProcessHighlight>()
  const failures: { readonly callId: string; readonly toolName: string; readonly reason: string }[] = []
  const blockedCalls: { readonly callId: string; readonly toolName: string; readonly reason: string }[] = []
  const mutatedPaths = new Map<string, { readonly callId: string; readonly rawPath: string; added: number; removed: number }>()
  const dshFsCommitPaths = new Set<string>()
  const scheduleOps: { readonly callId: string; readonly label: string }[] = []
  const imSends: { readonly callId: string; readonly detail: string }[] = []
  const agentSends: { readonly callId: string; readonly target: string }[] = []
  const terminalOps: { readonly callId: string; readonly label: string }[] = []
  const subagentLabels: string[] = []
  const gitCommits: { readonly callId: string; readonly detail: string }[] = []
  let unattributedAdded = 0
  let unattributedRemoved = 0
  let subagentCount = 0
  let firstSubagentCallId = ''

  const visit = (block: ToolCallBlock, depth: number): void => {
    if (depth > MAX_TOOL_CALL_TREE_DEPTH || seen.has(block.callId)) return
    seen.add(block.callId)
    const settled = !isRunningTool(block)
    const toolName = settled ? (block.call?.name ?? block.name) : block.name

    if (settled) {
      if (block.isError && block.error?.code !== 'interrupted') {
        const text = toolResultText(block)
        const reason = firstNonEmptyLine(text) || block.error?.name || ''
        if (isAutoReviewDenial(block)) {
          blockedCalls.push({ callId: block.callId, toolName, reason })
        } else {
          failures.push({ callId: block.callId, toolName, reason })
        }
      } else if (!block.isError) {
        const commit = dshFsCommitHighlight(block, options)
        if (commit !== null) {
          if (commit.pathKey !== '') dshFsCommitPaths.add(commit.pathKey)
          mergeHighlight(byDedupe, commit.highlight, true)
        } else if (FILE_MUTATION_TOOLS.has(toolName)) {
          const metaHunks = diffHunksFromMeta(block.meta)
          const paths = filePathsFromTool(toolName, block, metaHunks)
          for (const rawPath of paths) {
            if (!mutatedPaths.has(rawPath)) {
              mutatedPaths.set(rawPath, { callId: block.callId, rawPath, added: 0, removed: 0 })
            }
          }
          const fallback = metaHunks.length === 0 && toolName === 'write'
            ? writeFallbackHunk(block, paths)
            : null
          const hunks = fallback !== null ? [fallback] : metaHunks
          for (const hunk of hunks) {
            const totals = diffTotals([hunk])
            const targetPath = hunk.path !== '' ? hunk.path : (paths.length === 1 ? (paths[0] ?? '') : '')
            const entry = targetPath !== '' ? mutatedPaths.get(targetPath) : undefined
            if (entry !== undefined) {
              entry.added += totals.added
              entry.removed += totals.removed
            } else {
              unattributedAdded += totals.added
              unattributedRemoved += totals.removed
            }
          }
        } else if (SCHEDULE_WRITE_TOOLS.has(toolName)) {
          const title = nonEmptyString(block.args.text('title'))
            || nonEmptyString(block.args.text('name'))
            || nonEmptyString(block.args.text('scheduleId'))
            || nonEmptyString(block.args.text('id'))
          scheduleOps.push({ callId: block.callId, label: title })
        } else if (toolName === 'enter_worktree' || toolName === 'exit_worktree') {
          const branch = nonEmptyString(block.args.text('branch')) || nonEmptyString(block.args.text('name'))
          mergeHighlight(byDedupe, {
            id: `wt:${block.callId}`,
            dedupeKey: 'builtin:worktree',
            priority: 1,
            tone: 'accent',
            icon: 'github',
            label: toolName === 'enter_worktree'
              ? (branch !== '' ? `${isZh ? '工作树' : 'Worktree'} · ${clipLabel(branch, 14)}` : (isZh ? '进入工作树' : 'Enter worktree'))
              : (isZh ? '退出工作树' : 'Exit worktree'),
            callId: block.callId,
          }, false)
        } else if (IM_SEND_TOOLS.has(toolName)) {
          const detail = nonEmptyString(block.args.text('text')) || nonEmptyString(block.args.text('message'))
          imSends.push({ callId: block.callId, detail })
        } else if (toolName === 'plugin_manager') {
          const action = nonEmptyString(block.args.text('action'))
          if (PLUGIN_WRITE_ACTIONS.has(action)) {
            const target = nonEmptyString(block.args.text('target'))
            mergeHighlight(byDedupe, {
              id: `pm:${block.callId}`,
              dedupeKey: `builtin:plugin:${target || action}`,
              priority: 1,
              tone: 'accent',
              icon: 'tool',
              label: target !== '' ? `${isZh ? '插件' : 'Plugin'} · ${clipLabel(target, 14)}` : `${isZh ? '插件' : 'Plugin'} ${action}`,
              detail: `${action}${target !== '' ? ` ${target}` : ''}`,
              callId: block.callId,
            }, false)
          }
        } else if (SHELL_TOOLS.has(toolName)) {
          const cmd = nonEmptyString(block.args.text('command')) || nonEmptyString(block.args.text('cmd'))
          if (cmd !== '') {
            for (const match of detectShellActions(cmd)) {
              if (match.kind === 'git-commit') {
                gitCommits.push({ callId: block.callId, detail: firstNonEmptyLine(cmd) })
              } else {
                mergeHighlight(byDedupe, {
                  id: `sh:${block.callId}:${match.dedupeKey}`,
                  dedupeKey: match.dedupeKey,
                  priority: match.priority,
                  tone: match.tone,
                  icon: match.icon,
                  label: match.label,
                  detail: firstNonEmptyLine(cmd),
                  callId: block.callId,
                }, false)
              }
            }
          }
        } else if (toolName === 'send_message' || toolName === 'session_send_message') {
          const target = nonEmptyString(block.args.text('recipient'))
            || nonEmptyString(block.args.text('agent'))
            || nonEmptyString(block.args.text('sessionId'))
            || nonEmptyString(block.args.text('to'))
          agentSends.push({ callId: block.callId, target })
        } else if (toolName === 'interrupt_agent') {
          mergeHighlight(byDedupe, {
            id: `int:${block.callId}`,
            dedupeKey: 'builtin:agent-interrupt',
            priority: 2,
            tone: 'warning',
            icon: 'agent',
            label: isZh ? '中断子代理' : 'Stopped agent',
            callId: block.callId,
          }, false)
        } else if (TERMINAL_WRITE_TOOLS.has(toolName) || toolName === 'job_kill') {
          const detail = nonEmptyString(block.args.text('command')) || nonEmptyString(block.args.text('id'))
          terminalOps.push({ callId: block.callId, label: toolName === 'job_kill' ? (isZh ? '终止后台任务' : 'Killed job') : detail })
        } else if (toolName === 'create_goal' || toolName === 'update_goal') {
          const title = nonEmptyString(block.args.text('title')) || nonEmptyString(block.args.text('name'))
          mergeHighlight(byDedupe, {
            id: `goal:${block.callId}`,
            dedupeKey: 'builtin:goal',
            priority: 2,
            tone: 'neutral',
            icon: 'board',
            label: title !== '' ? `${isZh ? '目标' : 'Goal'} · ${clipLabel(title, 14)}` : (isZh ? '更新目标' : 'Goal updated'),
            detail: title || undefined,
            callId: block.callId,
          }, false)
        } else if (toolName === 'present') {
          const title = nonEmptyString(block.args.text('title')) || nonEmptyString(block.args.text('path'))
          mergeHighlight(byDedupe, {
            id: `present:${block.callId}`,
            dedupeKey: 'builtin:present',
            priority: 2,
            tone: 'neutral',
            icon: 'board',
            label: title !== '' ? `${isZh ? '交付' : 'Deliverable'} · ${clipLabel(title, 14)}` : (isZh ? '已呈现交付物' : 'Presented deliverable'),
            detail: title || undefined,
            callId: block.callId,
          }, false)
        }
      }
    }

    if (isSubagentDelegationTool(toolName) || toolName === 'spawn_teammate') {
      subagentCount += 1
      if (firstSubagentCallId === '') firstSubagentCallId = block.callId
      const name = nonEmptyString(block.args.text('name'))
        || nonEmptyString(block.args.text('label'))
        || nonEmptyString(block.args.text('role'))
        || nonEmptyString(block.args.text('description'))
      if (name !== '' && subagentLabels.length < MAX_DETAIL_ITEMS) {
        subagentLabels.push(clipLabel(name, 16))
      }
    }

    if (extractors.length > 0 && toolName !== '') {
      let emitted = 0
      for (const entry of extractors) {
        if (entry.toolName !== '*' && entry.toolName !== toolName) continue
        let produced: ReturnType<ToolHighlightExtractor>
        try {
          produced = entry.extractor({
            toolName,
            block,
            locale: options.locale,
            cwd: options.cwd,
            home: options.home,
          })
        } catch {
          continue
        }
        if (produced == null) continue
        const list = Array.isArray(produced) ? produced : [produced]
        for (const candidate of list) {
          if (emitted >= MAX_EXTRACTOR_RESULTS_PER_CALL) break
          if (!isValidHighlight(candidate)) continue
          emitted += 1
          mergeHighlight(byDedupe, candidate, true)
        }
      }
    }

    for (const child of block.subCalls) {
      visit(child, depth + 1)
    }
  }

  for (const block of blocks) visit(block, 0)

  if (failures.length > 0) {
    const recovered = recoveredToolFailures(options.turnBlocks ?? blocks, options.cwd)
    for (const resolved of [false, true]) {
      const items = failures.filter(item => recovered.has(item.callId) === resolved)
      const first = items[0]
      if (first === undefined) continue
      const count = items.length
      const summary = options.t(resolved ? 'message.highlight.recovered' : 'message.highlight.failed', { count })
      const detail = items.slice(0, MAX_DETAIL_ITEMS)
        .map(item => `${shortToolName(item.toolName, options.locale)}${item.reason !== '' ? `: ${item.reason}` : ''}`)
        .join('\n')
      mergeHighlight(byDedupe, {
        id: `${resolved ? 'recovered' : 'err'}:${first.callId}`,
        dedupeKey: resolved ? 'builtin:recovered' : 'builtin:errors',
        priority: resolved ? 3 : 0,
        tone: resolved ? 'neutral' : 'error',
        label: count === 1 ? `${summary} · ${shortToolName(first.toolName, options.locale)}` : summary,
        detail,
        callId: first.callId,
        icon: resolved ? 'sync' : 'error',
      }, false)
    }
  }

  const firstBlocked = blockedCalls[0]
  if (blockedCalls.length === 1 && firstBlocked !== undefined) {
    const toolLabel = shortToolName(firstBlocked.toolName, options.locale)
    mergeHighlight(byDedupe, {
      id: `blk:${firstBlocked.callId}`,
      dedupeKey: 'builtin:blocked',
      priority: 0,
      tone: 'error',
      icon: 'shield',
      label: isZh ? `已拦截 · ${toolLabel}` : `Blocked · ${toolLabel}`,
      detail: firstBlocked.reason !== '' ? `${toolLabel}: ${firstBlocked.reason}` : toolLabel,
      callId: firstBlocked.callId,
    }, false)
  } else if (blockedCalls.length > 1 && firstBlocked !== undefined) {
    const detail = blockedCalls
      .slice(0, MAX_DETAIL_ITEMS)
      .map(item => `${shortToolName(item.toolName, options.locale)}${item.reason !== '' ? `: ${item.reason}` : ''}`)
      .join('\n')
    mergeHighlight(byDedupe, {
      id: `blk:${firstBlocked.callId}`,
      dedupeKey: 'builtin:blocked',
      priority: 0,
      tone: 'error',
      icon: 'shield',
      label: isZh ? `${blockedCalls.length} 项拦截` : `${blockedCalls.length} blocked`,
      detail,
      callId: firstBlocked.callId,
    }, false)
  }

  const firstCommit = gitCommits[0]
  if (firstCommit !== undefined) {
    mergeHighlight(byDedupe, {
      id: `gitc:${firstCommit.callId}`,
      dedupeKey: 'git:commit',
      priority: 1,
      tone: 'neutral',
      icon: 'github',
      label: gitCommits.length > 1 ? `git commit ×${gitCommits.length}` : 'git commit',
      detail: gitCommits.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).join('\n'),
      callId: firstCommit.callId,
    }, false)
  }

  const firstSchedule = scheduleOps[0]
  if (firstSchedule !== undefined) {
    mergeHighlight(byDedupe, {
      id: `sched:${firstSchedule.callId}`,
      dedupeKey: 'builtin:schedule',
      priority: 1,
      tone: 'accent',
      icon: 'schedule',
      label: scheduleOps.length > 1
        ? (isZh ? `定时任务 ×${scheduleOps.length}` : `Schedules ×${scheduleOps.length}`)
        : (firstSchedule.label !== ''
          ? `${isZh ? '定时' : 'Schedule'} · ${clipLabel(firstSchedule.label, 14)}`
          : (isZh ? '更新定时' : 'Schedule updated')),
      detail: scheduleOps.slice(0, MAX_DETAIL_ITEMS).map(item => item.label).filter(Boolean).join('\n') || undefined,
      callId: firstSchedule.callId,
    }, false)
  }

  const firstIm = imSends[0]
  if (firstIm !== undefined) {
    mergeHighlight(byDedupe, {
      id: `im:${firstIm.callId}`,
      dedupeKey: 'builtin:im',
      priority: 1,
      tone: 'accent',
      icon: 'message',
      label: imSends.length > 1
        ? (isZh ? `外发消息 ×${imSends.length}` : `Sent IM ×${imSends.length}`)
        : (isZh ? '外发消息' : 'Sent IM'),
      detail: imSends.slice(0, MAX_DETAIL_ITEMS).map(item => item.detail).filter(Boolean).join('\n') || undefined,
      callId: firstIm.callId,
    }, false)
  }

  const remainingMutations = [...mutatedPaths.values()].filter(item => !dshFsCommitPaths.has(item.rawPath))
  let totalAdded = unattributedAdded
  let totalRemoved = unattributedRemoved
  for (const item of remainingMutations) {
    totalAdded += item.added
    totalRemoved += item.removed
  }
  const firstMutation = remainingMutations[0]
  if (remainingMutations.length === 1 && firstMutation !== undefined) {
    const diffSuffix = totalAdded > 0 || totalRemoved > 0 ? ` +${totalAdded} -${totalRemoved}` : ''
    mergeHighlight(byDedupe, {
      id: `file:${firstMutation.callId}`,
      dedupeKey: `file:${firstMutation.rawPath}`,
      priority: 1,
      tone: 'neutral',
      label: `${basenameOf(firstMutation.rawPath)}${diffSuffix}`,
      detail: displayPath(firstMutation.rawPath, options.cwd, options.home),
      callId: firstMutation.callId,
      icon: 'edit',
      filePath: firstMutation.rawPath,
    }, false)
  } else if (remainingMutations.length > 1 && firstMutation !== undefined) {
    const diffSuffix = totalAdded > 0 || totalRemoved > 0 ? ` +${totalAdded} -${totalRemoved}` : ''
    const base = isZh ? `修改 ${remainingMutations.length} 文件` : `Edited ${remainingMutations.length} files`
    const detail = remainingMutations
      .slice(0, MAX_DETAIL_ITEMS)
      .map(item => displayPath(item.rawPath, options.cwd, options.home))
      .join('\n')
    mergeHighlight(byDedupe, {
      id: `files:${firstMutation.callId}`,
      dedupeKey: 'builtin:files',
      priority: 1,
      tone: 'neutral',
      label: `${base}${diffSuffix}`,
      detail,
      callId: firstMutation.callId,
      icon: 'edit',
    }, false)
  }

  if (subagentCount > 0 && firstSubagentCallId !== '') {
    const name = subagentLabels[0]
    const label = subagentCount > 1
      ? options.t('message.highlight.subagents', { count: subagentCount })
      : name !== undefined ? options.t('message.highlight.namedSubagent', { name }) : options.t('message.highlight.subagent')
    mergeHighlight(byDedupe, {
      id: `agent:${firstSubagentCallId}`,
      dedupeKey: 'builtin:subagents',
      priority: 2,
      tone: 'neutral',
      label,
      detail: subagentLabels.length > 0 ? subagentLabels.join('\n') : undefined,
      callId: firstSubagentCallId,
      icon: 'agent',
    }, false)
  }

  const firstAgentSend = agentSends[0]
  if (firstAgentSend !== undefined) {
    mergeHighlight(byDedupe, {
      id: `asend:${firstAgentSend.callId}`,
      dedupeKey: 'builtin:agent-send',
      priority: 2,
      tone: 'neutral',
      icon: 'message',
      label: agentSends.length > 1
        ? (isZh ? `发信 ×${agentSends.length}` : `Messages ×${agentSends.length}`)
        : (firstAgentSend.target !== ''
          ? `${isZh ? '发信' : 'Message'} · ${clipLabel(firstAgentSend.target, 14)}`
          : (isZh ? '跨会话发信' : 'Sent message')),
      detail: agentSends.slice(0, MAX_DETAIL_ITEMS).map(item => item.target).filter(Boolean).join('\n') || undefined,
      callId: firstAgentSend.callId,
    }, false)
  }

  const firstTerminal = terminalOps[0]
  if (firstTerminal !== undefined) {
    mergeHighlight(byDedupe, {
      id: `term:${firstTerminal.callId}`,
      dedupeKey: 'builtin:terminal',
      priority: 2,
      tone: 'neutral',
      icon: 'terminal',
      label: terminalOps.length > 1
        ? (isZh ? `终端操作 ×${terminalOps.length}` : `Terminal ×${terminalOps.length}`)
        : (isZh ? '终端操作' : 'Terminal'),
      detail: terminalOps.slice(0, MAX_DETAIL_ITEMS).map(item => item.label).filter(Boolean).join('\n') || undefined,
      callId: firstTerminal.callId,
    }, false)
  }

  extractNonToolHighlights(nodes, turnEndReason, options, nodeExtractors, byDedupe, blocks.at(-1)?.callId ?? '')

  return [...byDedupe.values()]
    .sort((left, right) => left.priority - right.priority)
    .slice(0, MAX_HIGHLIGHTS_TOTAL)
}

/**
 * Summarize tool calls for collapsed Chat bars.
 * @param blocks - tool call trees to scan, visiting each call ID at most once.
 * @param options - Chat translator, extractor locale, and optional directories for display paths.
 * @param extractors - additional tool-specific or wildcard extractors, in registration order.
 * @returns up to 16 highlights in priority order, deduplicated by key, or an empty list if none apply.
 */
export function extractToolHighlights(
  blocks: readonly ToolCallBlock[],
  options: HighlightOptions,
  extractors: readonly ExtractorEntry[] = [],
): readonly ProcessHighlight[] {
  return extractProcessHighlights({ blocks }, options, extractors)
}

/**
 * Create a scoped Cordis registry for collapsed-bar tool and process-node highlights.
 * @param t - Chat translator bound to the active locale.
 * @returns a fresh registry with built-in highlights and no custom extractors.
 */
export function createChatToolHighlights(t: ChatFlowSlotProps['t']): ChatToolHighlights {
  const entries: ExtractorEntry[] = []
  const nodeEntries: NodeExtractorEntry[] = []
  const revision = createSnapshotStore(0)
  return {
    revision,
    register(toolName: string, extractor: ToolHighlightExtractor): () => void {
      if (typeof toolName !== 'string' || toolName === '' || typeof extractor !== 'function') {
        return () => {}
      }
      const entry: ExtractorEntry = { toolName, extractor }
      entries.push(entry)
      revision.set(revision.getSnapshot() + 1)
      let active = true
      return () => {
        if (!active) return
        active = false
        const index = entries.indexOf(entry)
        if (index !== -1) entries.splice(index, 1)
        revision.set(revision.getSnapshot() + 1)
      }
    },
    registerNode(nodeKind: ProcessHighlightNodeKind | '*', extractor: NodeHighlightExtractor): () => void {
      if (typeof nodeKind !== 'string' || nodeKind.length === 0 || typeof extractor !== 'function') {
        return () => {}
      }
      const entry: NodeExtractorEntry = { nodeKind, extractor }
      nodeEntries.push(entry)
      revision.set(revision.getSnapshot() + 1)
      let active = true
      return () => {
        if (!active) return
        active = false
        const index = nodeEntries.indexOf(entry)
        if (index !== -1) nodeEntries.splice(index, 1)
        revision.set(revision.getSnapshot() + 1)
      }
    },
    extract(blocks: readonly ToolCallBlock[], options: ProcessHighlightExtractOptions): readonly ProcessHighlight[] {
      return extractToolHighlights(blocks, { ...options, t }, entries)
    },
    extractProcess(source: ProcessHighlightSource, options: ProcessHighlightExtractOptions): readonly ProcessHighlight[] {
      return extractProcessHighlights(source, { ...options, t }, entries, nodeEntries)
    },
  }
}
