import { hasAssistantReplyContent } from '../contract/assistant-content.ts'
import { isVisibleChatNode } from '../contract/chat-visibility.ts'
import type { ChatNode } from '../contract/chat-nodes.ts'
import type { ProcessHighlightNode } from '../contract/process-highlights.ts'
import type {
  ChatLocationNodeIndex, ChatNodeStore, ChatTurnProcessPresentation, ToolCallBlock,
} from '../contract/snapshot.ts'
import { isAtOrOutside } from '../contract/group-tree.ts'

function sameArrayRef<T>(
  left: readonly T[] | undefined,
  right: readonly T[] | undefined,
): boolean {
  if (left === right) return true
  if (left === undefined || right === undefined || left.length !== right.length) return false
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false
  }
  return true
}

function isHighlightProcessNode(node: ChatNode): node is ProcessHighlightNode {
  return node.kind === 'context' || node.kind === 'model-retry' || node.kind === 'compaction'
}

function nodeTurn(node: ChatNode | undefined): number | undefined {
  const location = node?.location
  return location?.kind === 'turn' || location?.kind === 'step' ? location.turn.turn : undefined
}

function samePresentation(
  left: ChatTurnProcessPresentation | undefined,
  right: ChatTurnProcessPresentation | undefined,
): boolean {
  return left === right || (left !== undefined && right !== undefined
    && left.spec === right.spec
    && left.turn === right.turn
    && left.turnStarted === right.turnStarted
    && left.turnClosed === right.turnClosed
    && left.hasExternalProcess === right.hasExternalProcess
    && left.hasIntermediateReply === right.hasIntermediateReply
    && left.hasInterleavedInput === right.hasInterleavedInput
    && sameArrayRef(left.toolBlocks, right.toolBlocks)
    && sameArrayRef(left.processNodes, right.processNodes))
}

function derivePresentation(
  turn: number,
  locations: ChatLocationNodeIndex,
  nodes: ChatNodeStore,
): ChatTurnProcessPresentation | undefined {
  const keys = locations.getTurn(turn)
  const control = keys
    .map(key => nodes.get(key) as ChatNode | undefined)
    .find((node): node is ChatNode<'turn-process'> => node?.kind === 'turn-process')
  if (control === undefined) return undefined

  const spec = control.data
  const location = control.location
  if (location.kind !== 'turn' && location.kind !== 'step') return undefined
  let openingHumanAnchor: number | undefined
  for (const key of keys) {
    const node = nodes.get(key) as ChatNode | undefined
    if (node !== undefined && isAtOrOutside(node, 'input')
      && (spec.controlAnchorSeq === location.turn.start?.seq || node.anchorSeq < spec.controlAnchorSeq)) {
      openingHumanAnchor = Math.max(openingHumanAnchor ?? node.anchorSeq, node.anchorSeq)
    }
  }

  let hasExternalProcess = false
  let hasIntermediateReply = false
  let hasInterleavedInput = false
  const toolBlocks: ToolCallBlock[] = []
  const processNodes: ProcessHighlightNode[] = []
  for (const key of keys) {
    const node = nodes.get(key) as ChatNode | undefined
    if (node === undefined || !isVisibleChatNode(node) || node.kind === 'turn-process') continue
    if (isAtOrOutside(node, 'input')
      && (openingHumanAnchor === undefined || node.anchorSeq > openingHumanAnchor)) {
      hasInterleavedInput = true
    }
    if (isAtOrOutside(node, 'turn')
      || node.anchorSeq < spec.processStartSeq
      || (spec.answerAnchorSeq !== null && node.anchorSeq >= spec.answerAnchorSeq)) continue
    if (node.kind === 'tool-call') {
      toolBlocks.push(node.data.root)
    } else if (isHighlightProcessNode(node)) {
      processNodes.push(node)
    }
    if (node.kind !== 'assistant-step' || spec.answerStep === null || node.data.step !== spec.answerStep) {
      hasExternalProcess = true
      if (node.kind === 'assistant-step' && hasAssistantReplyContent(node.data.blocks)) {
        hasIntermediateReply = true
      }
    }
  }
  return {
    turn,
    spec,
    turnStarted: location.turn.start !== undefined,
    turnClosed: location.turn.status === 'closed',
    hasExternalProcess,
    hasIntermediateReply,
    hasInterleavedInput,
    ...(toolBlocks.length > 0 ? { toolBlocks } : {}),
    ...(processNodes.length > 0 ? { processNodes } : {}),
  }
}

/** Mutable projection of cross-Node process layout facts by Turn. */
export class ChatTurnProcessProjector {
  private presentations = new Map<number, ChatTurnProcessPresentation>()

  /**
   * Read the retained process presentation for a Node's Turn.
   * @param node - Current Chat Node.
   * @returns The Turn's process presentation, when present.
   */
  get(node: ChatNode | undefined): ChatTurnProcessPresentation | undefined {
    const turn = nodeTurn(node)
    return turn === undefined ? undefined : this.presentations.get(turn)
  }

  /**
   * Replace every projected Turn.
   * @param order - visible Chat Node order.
   * @param locations - current Chat Location index.
   * @param nodes - current Chat Node store.
   * @returns Turns whose process presentation changed.
   */
  replace(
    order: readonly string[],
    locations: ChatLocationNodeIndex,
    nodes: ChatNodeStore,
  ): ReadonlySet<number> {
    const turns = new Set<number>()
    for (const key of order) {
      const turn = nodeTurn(nodes.get(key) as ChatNode | undefined)
      if (turn !== undefined) turns.add(turn)
    }
    const changed = new Set<number>()
    for (const turn of new Set([...this.presentations.keys(), ...turns])) {
      if (this.set(turn, turns.has(turn) ? derivePresentation(turn, locations, nodes) : undefined)) {
        changed.add(turn)
      }
    }
    return changed
  }

  /**
   * Recompute selected Turns after incremental Node changes.
   * @param turns - affected Turn numbers.
   * @param locations - current Chat Location index.
   * @param nodes - current Chat Node store.
   * @returns Turns whose process presentation changed.
   */
  update(
    turns: ReadonlySet<number>,
    locations: ChatLocationNodeIndex,
    nodes: ChatNodeStore,
  ): ReadonlySet<number> {
    const changed = new Set<number>()
    for (const turn of turns) {
      if (this.set(turn, derivePresentation(turn, locations, nodes))) changed.add(turn)
    }
    return changed
  }

  private set(turn: number, next: ChatTurnProcessPresentation | undefined): boolean {
    const current = this.presentations.get(turn)
    if (samePresentation(current, next)) return false
    if (next === undefined) this.presentations.delete(turn)
    else this.presentations.set(turn, next)
    return true
  }
}
