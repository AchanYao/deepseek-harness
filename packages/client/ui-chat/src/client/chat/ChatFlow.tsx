/** Ordered Chat rows, local echoes, and running status share the flow slot's parent. */
import { memo, type ReactElement } from 'react'
import type { PendingSubmission, SessionListState } from '@deepseek-ai/dsh-api-session-controller/client'
import type { RenderEntry } from '@deepseek-ai/dsh-client-ui-conversation/client'
import { assertNever } from '@deepseek-ai/dsh-util-values'
import type { ChatConversationViewNode, ChatNode } from '../contract/chat-nodes.ts'
import type { ChatFlowSlotProps } from '../contract/slots.ts'
import type { ContextMessageNode } from '../contract/snapshot.ts'
import { ChatNodeSeat } from './ChatNodeSeat.tsx'
import { ChatGroupSeat } from './ChatGroupSeat.tsx'
import { TurnTriggerBatchView } from './EventNoticeView.tsx'
import { PendingSteeringBubble, PendingSubmissionBubble } from './MessageItem.tsx'
import { chatRenderKey } from './render-entry.ts'
import { RunningStatus } from './RunningStatus.tsx'
import { turnTriggerDetails } from './turn-trigger.ts'
import viewCss from './ChatView.module.css'
import noticeCss from './EventNoticeView.module.css'

const useFallbackFlowSessions = <T,>(selector: (state: SessionListState) => T): T | undefined => {
  void selector
  return undefined
}

function turnOfNode(node: ChatConversationViewNode | undefined): number | undefined {
  const location = node?.location
  if (location === undefined) return undefined
  return location.kind === 'turn' || location.kind === 'step' ? location.turn.turn : undefined
}

function asBatchableTurnTrigger(node: ChatConversationViewNode | undefined): (ChatNode<'turn-trigger'> & { readonly turn: number }) | null {
  if (node === undefined || node.kind !== 'turn-trigger') return null
  const turn = turnOfNode(node)
  if (turn === undefined) return null
  const routed = node as ChatNode<'turn-trigger'>
  if (turnTriggerDetails(routed.data).compact) return null
  return Object.assign({}, routed, { turn })
}

/** A local submission echo, or a Host-pending steering item without a local submission. */
type PendingInput = ChatFlowSlotProps['pendingInputs'][number]

/** Whether the echo is a local submission rather than a Host-pending steering item. */
function isLocalSubmission(item: PendingInput): item is PendingSubmission {
  return 'requestId' in item
}

/** Whether the echo is a local submission that opens a new Turn. */
function isTranscriptEcho(item: PendingInput): boolean {
  return isLocalSubmission(item) && item.placement === 'transcript'
}

/** Render the flow without adding a DOM parent or changing keyed row positions. */
export const ChatFlow = memo(function ChatFlow({
  entries, pendingInputs, lastInputTurn, deferCollapse,
  sessionId, useSessions,
  useSession, useChat, useChatNode, useChatNodeBottom, useChatNodeProcess, useChatGroup, usePresentation, useConnectionState,
  useStore, actions, renderSlot, renderFactorySlot, t, useGroupAction, useGroupHeaderAction,
  cwd, openFile, inspectCall, inspectRequest, forkAt, loadImage,
}: ChatFlowSlotProps) {
  const nodeStore = useChat(snapshot => snapshot.nodes)
  const sessions = (useSessions ?? useFallbackFlowSessions)(state => state)
  const running = useSession(snapshot => snapshot.running)
  const disconnected = useConnectionState(state => state === 'disconnected' || state === 'connecting')
  const latestTurnAnchor = useChat(snapshot => snapshot.navigation.items().at(-1)?.anchorKey)
  const runningStartTime = useChatNode(latestTurnAnchor ?? '', (node) => {
    const location = node?.location
    return location?.kind === 'turn' || location?.kind === 'step'
      ? location.turn.status === 'open' ? location.turn.start?.time : undefined
      : undefined
  })
  const latestTurnOpen = useChatNode(latestTurnAnchor ?? '', (node) => {
    const location = node?.location
    return (location?.kind === 'turn' || location?.kind === 'step') && location.turn.status === 'open'
  })
  const holding = !running && latestTurnOpen
  const seatProps = {
    nodeStore, useChatNode, useChatNodeBottom, useChatNodeProcess, usePresentation,
    useStore, actions, renderSlot, t, useGroupAction, deferCollapse,
    cwd, openFile, inspectCall, inspectRequest, forkAt, loadImage,
  }
  const rows: ReactElement[] = []
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index]
    if (entry === undefined) continue
    switch (entry.kind) {
      case 'node': {
        const firstTrigger = entry.groupPart === undefined
          ? asBatchableTurnTrigger(nodeStore.get(entry.key))
          : null
        if (firstTrigger !== null) {
          const batchEntries: Extract<RenderEntry, { kind: 'node' }>[] = [entry]
          const batchNodes: ContextMessageNode[] = [firstTrigger.data]
          while (index + 1 < entries.length) {
            const nextEntry = entries[index + 1]
            if (nextEntry === undefined || nextEntry.kind !== 'node' || nextEntry.groupPart !== undefined) break
            const nextTrigger = asBatchableTurnTrigger(nodeStore.get(nextEntry.key))
            if (nextTrigger === null || nextTrigger.turn !== firstTrigger.turn) break
            batchEntries.push(nextEntry)
            batchNodes.push(nextTrigger.data)
            index += 1
          }
          if (batchEntries.length >= 2) {
            const batchKey = chatRenderKey(entry)
            rows.push(
              <div
                key={batchKey}
                className={viewCss.flowItem}
                data-chat-anchor-key={entry.key}
                data-chat-flow-key={entry.key}
                data-chat-paging-anchor=""
                data-chat-node-key={entry.key}
                data-chat-flow-kind="turn-trigger"
                data-chat-turn={firstTrigger.turn}
              >
                <TurnTriggerBatchView
                  nodes={batchNodes}
                  currentSessionId={sessionId}
                  sessions={sessions}
                  t={t}
                >
                  {batchEntries.map(member => (
                    <div key={chatRenderKey(member)} className={noticeCss.batchItem}>
                      <ChatNodeSeat {...seatProps} nodeKey={member.key} />
                    </div>
                  ))}
                </TurnTriggerBatchView>
              </div>,
            )
            break
          }
        }
        rows.push(
          <ChatNodeSeat {...seatProps} key={chatRenderKey(entry)} nodeKey={entry.key}
            {...entry.groupPart === undefined ? {} : { groupPart: entry.groupPart }} />,
        )
        break
      }
      case 'group':
        rows.push(
          <ChatGroupSeat {...seatProps} key={chatRenderKey(entry)} groupKey={entry.key}
            useChatGroup={useChatGroup} useGroupHeaderAction={useGroupHeaderAction} />,
        )
        break
      default:
        rows.push(assertNever(entry))
    }
  }
  // Transcript echoes open the running Turn and precede the status; steering
  // and Inbox echoes follow it, so the status stays on the running Turn's tail.
  // The first transcript echo opens the next Turn, whose first claim takes the
  // steering already pending ahead of it before that prompt; those echoes lead
  // the same Turn in claim order.
  const firstTranscript = pendingInputs.findIndex(isTranscriptEcho)
  const leadingRows: ReactElement[] = []
  const openingRows: ReactElement[] = []
  const pendingRows: ReactElement[] = []
  for (const [index, item] of pendingInputs.entries()) {
    const row = isLocalSubmission(item)
      ? <PendingSubmissionBubble key={item.requestId} submission={item}
        loadImage={loadImage} renderFactorySlot={renderFactorySlot} t={t} />
      : <PendingSteeringBubble key={item.id} content={item.content}
        loadImage={loadImage} renderFactorySlot={renderFactorySlot} t={t} />
    if (index <= firstTranscript) leadingRows.push(row)
    else if (isTranscriptEcho(item)) openingRows.push(row)
    else pendingRows.push(row)
  }
  const hasEchoBeforeRunning = leadingRows.length > 0 || openingRows.length > 0
  const tail = entries.at(-1)
  const node = tail?.kind === 'node' ? nodeStore.get(tail.key) : undefined
  // An empty opening control follows the echoes that lead its Turn.
  // All rows share this keyed list so inserting the control keeps the echoes mounted.
  if (node?.kind === 'turn-process' && node.location.kind === 'turn'
    && node.location.turn.status === 'open' && node.location.turn.turn !== lastInputTurn) {
    rows.splice(rows.length - 1, 0, ...leadingRows.splice(0))
  }
  let showRunningDivider = false
  if ((running || holding) && !hasEchoBeforeRunning) {
    for (let index = entries.length - 1; index >= 0; index -= 1) {
      const entry = entries[index]
      if (entry === undefined) continue
      if (entry.kind === 'group') {
        showRunningDivider = true
        break
      }
      const item = nodeStore.get(entry.key)
      if (item === undefined) continue
      if (item.kind === 'turn-process'
        && (item.location.kind === 'turn' || item.location.kind === 'step')
        && item.location.turn.status === 'open') {
        continue
      }
      if (item.kind === 'user' || item.kind === 'steering' || item.kind === 'turn-trigger') {
        showRunningDivider = false
        break
      }
      showRunningDivider = true
      break
    }
  }
  // Rows enter before the keyed status and echoes after it, so React never moves its DOM node. The
  // running bit and the Turn's end arrive separately: after the bit clears, an open latest Turn keeps
  // the status slot (hidden) until its actions row takes the slot in the same commit.
  return [
    ...rows, ...leadingRows, ...openingRows,
    ...running || holding ? [<RunningStatus key="running" startTime={runningStartTime} paused={disconnected}
      holding={holding} showDivider={showRunningDivider} t={t} />] : [],
    ...pendingRows,
  ]
})
