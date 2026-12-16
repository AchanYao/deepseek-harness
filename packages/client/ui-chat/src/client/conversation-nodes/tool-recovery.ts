import type { ToolCallBlock, ToolResultNode } from '@deepseek-ai/dsh-client-ui-conversation/client'
import { isAbsoluteWorkspacePath, resolveWorkspacePath } from '@deepseek-ai/dsh-util-workspace-path'
import { isRunningTool } from '../contract/chat-nodes.ts'
import { MAX_TOOL_CALL_TREE_DEPTH } from '../model/tool-call-tree.ts'

function pathKey(path: string, cwd?: string): string {
  const resolved = resolveWorkspacePath(cwd, path).replace(/\\/gu, '/')
  const root = /^(?:[A-Za-z]:\/|\/\/|\/)/u.exec(resolved)?.[0] ?? ''
  const parts: string[] = []
  for (const part of resolved.slice(root.length).split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..' && parts.length > 0 && parts.at(-1) !== '..') parts.pop()
    else if (part !== '..' || root === '') parts.push(part)
  }
  return root + parts.join('/')
}

function readPath(block: ToolResultNode): string | undefined {
  return block.args.text('path') || block.args.text('file_path')
}

function missingFile(block: ToolResultNode): boolean {
  return block.error?.code === 'ENOENT' || block.content.some(item =>
    item.type === 'text' && /^\s*(?:Error:\s*)?ENOENT\b/u.test(item.text))
}

/**
 * Match failures to later successful calls without changing the original tool records.
 * @param blocks Root calls from one Turn, including nested program calls.
 * @param cwd Workspace directory for resolving relative file names.
 * @returns IDs of failures with a confirmed recovery.
 */
export function recoveredToolFailures(blocks: readonly ToolCallBlock[], cwd?: string): ReadonlySet<string> {
  const results: ToolResultNode[] = []
  const seen = new Set<string>()
  const visit = (block: ToolCallBlock, depth: number): void => {
    if (depth > MAX_TOOL_CALL_TREE_DEPTH || seen.has(block.callId)) return
    seen.add(block.callId)
    if (!isRunningTool(block)) results.push(block)
    for (const child of block.subCalls) visit(child, depth + 1)
  }
  for (const block of blocks) visit(block, 0)

  const recovered = new Set<string>()
  const failures = new Map<string, ToolResultNode>()
  const found = new Map<string, string | null>()
  const missing = new Map<string, ToolResultNode[]>()
  const remember = (path: string, block: ToolResultNode): void => {
    const list = missing.get(path)
    if (list === undefined) missing.set(path, [block])
    else list.push(block)
  }
  // Dispatch trees are in call order, not completion order. Freeze find evidence at the failure.
  for (const block of results.sort((a, b) => a.seq - b.seq)) {
    if (block.isError) {
      failures.set(block.callId, block)
      if (block.name !== 'read' || !missingFile(block)) continue
      const path = readPath(block)
      if (!path) continue
      remember(pathKey(path, cwd), block)
      const target = found.get(path)
      if (target) remember(target, block)
      continue
    }
    const meta = block.meta !== null && typeof block.meta === 'object' ? block.meta as Record<string, unknown> : {}
    if (block.error !== undefined || meta.isError === true || meta.cancelled === true || meta.signal != null
      || (meta.exitCode !== undefined && meta.exitCode !== 0) || (meta.exit_code !== undefined && meta.exit_code !== 0)) continue
    if (block.name === 'bash' && meta.exitCode !== 0 && meta.exit_code !== 0) {
      const first = block.content[0]
      if (first?.type !== 'text' || !/^Command exited with code 0\.(?:\r?\n|$)/u.test(first.text)) continue
    }
    if (block.name === 'find' && Array.isArray(meta.paths)) {
      const base = typeof meta.basePath === 'string' ? meta.basePath : block.args.text('path')
      if (base) {
        for (const path of meta.paths) {
          if (typeof path !== 'string' || isAbsoluteWorkspacePath(path)) continue
          const target = pathKey(path, resolveWorkspacePath(cwd, base))
          const previous = found.get(path)
          found.set(path, previous === undefined || previous === target ? target : null)
        }
      }
    }
    // A later result alone cannot distinguish a retry from a concurrent sibling.
    if (block.callTime === null) continue
    const retryOf = block.args.text('retryOf') ?? meta.retryOf
    const original = typeof retryOf === 'string' ? failures.get(retryOf) : undefined
    if (original !== undefined && original.name !== '' && original.name === block.name && block.callTime > original.time) {
      recovered.add(original.callId)
    }
    if (block.name !== 'read') continue
    const path = typeof meta.path === 'string' ? meta.path : readPath(block)
    if (!path) continue
    for (const failure of missing.get(pathKey(path, cwd)) ?? []) {
      if (block.callTime > failure.time) recovered.add(failure.callId)
    }
  }
  return recovered
}
