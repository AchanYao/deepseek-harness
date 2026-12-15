import { createSnapshotStore } from '@deepseek-ai/dsh-client-store'
import type { ToolCallBlock, ToolResultNode } from '@deepseek-ai/dsh-client-ui-conversation/client'
import { abbreviateHomePath, relativizeToCwd } from '@deepseek-ai/dsh-util-workspace-path'
import { isRunningTool } from '../contract/chat-nodes.ts'
import type {
  ChatToolHighlights, ProcessHighlight, ProcessHighlightExtractOptions,
  ProcessHighlightIcon, ToolHighlightExtractor,
} from '../contract/process-highlights.ts'
import { isSubagentDelegationTool } from '../contract/turn-process.ts'
import { MAX_TOOL_CALL_TREE_DEPTH } from '../model/tool-call-tree.ts'

const MAX_EXTRACTOR_RESULTS_PER_CALL = 4
const MAX_HIGHLIGHTS_TOTAL = 16
const MAX_DETAIL_ITEMS = 5
const FILE_MUTATION_TOOLS = new Set(['write', 'edit', 'apply_patch'])

interface ExtractorEntry {
  readonly toolName: string
  readonly extractor: ToolHighlightExtractor
}

interface DiffSummary {
  readonly added: number
  readonly removed: number
  readonly paths: readonly string[]
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function nonEmptyString(value: unknown): string {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : ''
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

function basenameOf(rawPath: string): string {
  const normalized = rawPath.replace(/\\/gu, '/').replace(/\/+$/u, '')
  const index = normalized.lastIndexOf('/')
  return index === -1 ? normalized : normalized.slice(index + 1) || normalized
}

function displayPath(rawPath: string, cwd?: string, home?: string): string {
  return abbreviateHomePath(relativizeToCwd(rawPath, cwd), home)
}

function countLines(text: string): number {
  if (text === '') return 0
  return text.endsWith('\n') ? text.split('\n').length - 1 : text.split('\n').length
}

function diffSummaryFromMeta(meta: unknown): DiffSummary {
  if (!isPlainRecord(meta) || !Array.isArray(meta.diffs)) {
    return { added: 0, removed: 0, paths: [] }
  }
  let added = 0
  let removed = 0
  const paths: string[] = []
  const seen = new Set<string>()
  for (const entry of meta.diffs) {
    if (!isPlainRecord(entry)) continue
    const path = nonEmptyString(entry.path)
    if (path !== '' && !seen.has(path)) {
      seen.add(path)
      paths.push(path)
    }
    const oldText = typeof entry.oldText === 'string' ? entry.oldText : ''
    const newText = typeof entry.newText === 'string' ? entry.newText : ''
    if (oldText !== newText) {
      if (oldText === '') added += countLines(newText)
      else if (newText === '') removed += countLines(oldText)
      else {
        const oldLines = oldText.split('\n')
        const newLines = newText.split('\n')
        let prefix = 0
        while (prefix < oldLines.length && prefix < newLines.length && oldLines[prefix] === newLines[prefix]) {
          prefix += 1
        }
        let suffix = 0
        while (
          suffix < oldLines.length - prefix
          && suffix < newLines.length - prefix
          && oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
        ) {
          suffix += 1
        }
        removed += Math.max(0, oldLines.length - prefix - suffix)
        added += Math.max(0, newLines.length - prefix - suffix)
      }
    }
  }
  return { added, removed, paths }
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

function filePathsFromTool(toolName: string, block: ToolResultNode): string[] {
  const meta = isPlainRecord(block.meta) ? block.meta : undefined
  const fromDiffs = diffSummaryFromMeta(meta).paths
  if (fromDiffs.length > 0) return [...fromDiffs]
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
  }
  const dict = locale === 'zh' ? zhMap : enMap
  return dict[toolName] ?? toolName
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
  return {
    pathKey: canonicalPath,
    highlight: {
      id: `dshfs:${block.callId}`,
      dedupeKey: `dshfs:${dedupeId}`,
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
  return typeof value.id === 'string' && value.id !== ''
    && typeof value.dedupeKey === 'string' && value.dedupeKey !== ''
    && typeof value.label === 'string' && value.label.trim() !== ''
    && typeof value.callId === 'string' && value.callId !== ''
    && (priority === 0 || priority === 1 || priority === 2 || priority === 3)
    && (tone === 'error' || tone === 'accent' || tone === 'neutral')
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
    byDedupe.set(item.dedupeKey, item)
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

/**
 * Summarize tool calls for collapsed Chat bars.
 * @param blocks - tool call trees to scan, visiting each call ID at most once.
 * @param options - locale for labels and optional working and home directories for display paths.
 * @param extractors - additional tool-specific or wildcard extractors, in registration order.
 * @returns up to 16 highlights in priority order, deduplicated by key, or an empty list if none apply.
 */
export function extractToolHighlights(
  blocks: readonly ToolCallBlock[],
  options: ProcessHighlightExtractOptions,
  extractors: readonly ExtractorEntry[] = [],
): readonly ProcessHighlight[] {
  if (blocks.length === 0) return []
  const seen = new Set<string>()
  const byDedupe = new Map<string, ProcessHighlight>()
  const failures: { readonly callId: string; readonly toolName: string; readonly reason: string }[] = []
  const mutatedPaths = new Map<string, { readonly callId: string; readonly rawPath: string }>()
  const dshFsCommitPaths = new Set<string>()
  let totalAdded = 0
  let totalRemoved = 0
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
        failures.push({ callId: block.callId, toolName, reason })
      } else if (!block.isError) {
        const commit = dshFsCommitHighlight(block, options)
        if (commit !== null) {
          if (commit.pathKey !== '') dshFsCommitPaths.add(commit.pathKey)
          mergeHighlight(byDedupe, commit.highlight, true)
        } else if (FILE_MUTATION_TOOLS.has(toolName)) {
          const paths = filePathsFromTool(toolName, block)
          const diff = diffSummaryFromMeta(block.meta)
          totalAdded += diff.added
          totalRemoved += diff.removed
          for (const rawPath of paths) {
            if (!mutatedPaths.has(rawPath)) {
              mutatedPaths.set(rawPath, { callId: block.callId, rawPath })
            }
          }
        }
      }
    }

    if (isSubagentDelegationTool(toolName)) {
      subagentCount += 1
      if (firstSubagentCallId === '') firstSubagentCallId = block.callId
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

  const isZh = options.locale === 'zh'

  const firstFailure = failures[0]
  if (failures.length === 1 && firstFailure !== undefined) {
    const toolLabel = shortToolName(firstFailure.toolName, options.locale)
    const label = isZh ? `1 项失败 · ${toolLabel}` : `1 failed · ${toolLabel}`
    mergeHighlight(byDedupe, {
      id: `err:${firstFailure.callId}`,
      dedupeKey: 'builtin:errors',
      priority: 0,
      tone: 'error',
      label,
      detail: firstFailure.reason !== '' ? `${toolLabel}: ${firstFailure.reason}` : toolLabel,
      callId: firstFailure.callId,
      icon: 'error',
    }, false)
  } else if (failures.length > 1 && firstFailure !== undefined) {
    const label = isZh ? `${failures.length} 项失败` : `${failures.length} failed`
    const detail = failures
      .slice(0, MAX_DETAIL_ITEMS)
      .map(item => `${shortToolName(item.toolName, options.locale)}${item.reason !== '' ? `: ${item.reason}` : ''}`)
      .join('\n')
    mergeHighlight(byDedupe, {
      id: `err:${firstFailure.callId}`,
      dedupeKey: 'builtin:errors',
      priority: 0,
      tone: 'error',
      label,
      detail,
      callId: firstFailure.callId,
      icon: 'error',
    }, false)
  }

  const remainingMutations = [...mutatedPaths.values()].filter(item => !dshFsCommitPaths.has(item.rawPath))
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
    const label = isZh
      ? (subagentCount > 1 ? `子智能体 ×${subagentCount}` : '子智能体')
      : (subagentCount > 1 ? `Subagents ×${subagentCount}` : 'Subagent')
    mergeHighlight(byDedupe, {
      id: `agent:${firstSubagentCallId}`,
      dedupeKey: 'builtin:subagents',
      priority: 3,
      tone: 'neutral',
      label,
      callId: firstSubagentCallId,
      icon: 'agent',
    }, false)
  }

  return [...byDedupe.values()]
    .sort((left, right) => left.priority - right.priority)
    .slice(0, MAX_HIGHLIGHTS_TOTAL)
}

/**
 * Create a scoped Cordis registry for collapsed-bar tool highlights.
 * @returns a fresh registry with built-in highlights and no custom extractors.
 */
export function createChatToolHighlights(): ChatToolHighlights {
  const entries: ExtractorEntry[] = []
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
    extract(blocks: readonly ToolCallBlock[], options: ProcessHighlightExtractOptions): readonly ProcessHighlight[] {
      return extractToolHighlights(blocks, options, entries)
    },
  }
}
