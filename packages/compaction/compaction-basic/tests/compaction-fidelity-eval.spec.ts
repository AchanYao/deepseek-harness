import { describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { createMessage, createSystemMessage, createUserMessage, LlmAdapter } from '@deepseek-ai/dsh-llm'
import type { LlmResolvedModelInfo, StreamChunk } from '@deepseek-ai/dsh-llm'
import LlmRuntime from '@deepseek-ai/dsh-llm'
import PersistedSessionDataService from '@deepseek-ai/dsh-session-data-persisted'
import SessionStore from '@deepseek-ai/dsh-session-store'
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection'
import TokenMeter from '@deepseek-ai/dsh-token-meter'
import { createDetachedSession } from '@deepseek-ai/dsh-agent-loop-testkit'
import BasicCompactionEngine from '@deepseek-ai/dsh-compaction-basic'
import type { Agent } from '@deepseek-ai/dsh-agent'
import type { SummarizationInput, SummaryResult } from '@deepseek-ai/dsh-compaction-basic/src/summarizer.ts'
import {
  COMPACTION_FIDELITY_EVAL_CASES,
  bloatedNonShrinkingSummarizer,
  evaluateCompactionFidelity,
  lossyNopSummarizer,
  offlineExtractiveOracleSummarizer,
  runCompactionEvalCase,
  staleDecisionEchoSummarizer,
} from './fixtures/compaction-fidelity-eval.ts'

describe('offline compaction fidelity eval suite (>=10 key-fact preservation cases)', () => {
  it('defines at least 10 distinct key-fact preservation eval cases with unique IDs', () => {
    expect(COMPACTION_FIDELITY_EVAL_CASES.length).toBeGreaterThanOrEqual(10)
    const ids = COMPACTION_FIDELITY_EVAL_CASES.map(evalCase => evalCase.id)
    expect(new Set(ids).size).toBe(ids.length)
    const totalAssertions = COMPACTION_FIDELITY_EVAL_CASES.reduce((sum, c) => sum + c.facts.length, 0)
    expect(totalAssertions).toBeGreaterThanOrEqual(20)
  })

  it.each(COMPACTION_FIDELITY_EVAL_CASES)(
    '$id ($category): preserves all critical facts offline with oracle summarizer',
    async (evalCase) => {
      const outcome = await runCompactionEvalCase(evalCase, offlineExtractiveOracleSummarizer)

      expect(outcome.compactionResult).not.toBeNull()
      expect(outcome.shrank).toBe(true)
      expect(outcome.compressionRatio).toBeLessThan(1)
      expect(outcome.envelopeValid).toBe(true)
      expect(outcome.toolPairingBalanced).toBe(true)
      expect(outcome.bracketComplete).toBe(true)
      expect(outcome.factResults.filter(fact => !fact.passed)).toEqual([])
      expect(outcome.factRecall).toBe(1)
      expect(outcome.passed).toBe(true)

      // Scenario-specific structural mechanics assertions.
      if (evalCase.id === 'CF-07') {
        expect(outcome.summarizerAttempts).toBe(2)
      }
      if (evalCase.id === 'CF-10') {
        // Prove anti-leakage: the summarizer never received the retained tail turn,
        // yet the post-compaction surface still carries its facts verbatim in the tail.
        const allSummarizerText = outcome.capturedInputs
          .flatMap(input => input.messages)
          .flatMap(msg => msg.content)
          .map(block => block.type === 'text' ? block.text : '')
          .join('\n')
        expect(allSummarizerText).not.toContain('ROLLBACK_WINDOW_MIN=15')
      }
      if (evalCase.id === 'CF-11') {
        expect(outcome.summarizerAttempts).toBe(2)
      }
      if (evalCase.id === 'CF-12') {
        expect(outcome.envelope?.quotePrecedesSummary).toBe(true)
        expect(outcome.envelope?.summaryCloseCount).toBe(1)
        expect(outcome.envelope?.recentCloseCount).toBe(1)
      }
    },
  )

  it('produces a 100% pass aggregate fidelity report under the offline extractive oracle', async () => {
    const report = await evaluateCompactionFidelity('offline-extractive-oracle', offlineExtractiveOracleSummarizer)

    expect(report.totalCases).toBe(COMPACTION_FIDELITY_EVAL_CASES.length)
    expect(report.passedCases).toBe(report.totalCases)
    expect(report.overallFactRecall).toBe(1)
    expect(report.avgCompressionRatio).toBeLessThan(0.7)
  })
})

describe('bidirectional verifier calibration (nop, stale-fact, exclusion, and fail-closed checks)', () => {
  it('fails the lossy nop summarizer on summary-dependent facts while confirming deterministic harness survival', async () => {
    const report = await evaluateCompactionFidelity('lossy-nop', lossyNopSummarizer)

    // Verifier MUST reject a generic boilerplate summarizer.
    expect(report.passedCases).toBeLessThan(report.totalCases)
    expect(report.overallFactRecall).toBeLessThan(0.6)

    // Summary-only fact cases (constraints, code anchors, numeric budgets, next steps, tool head/tail, chained carry-over) fail.
    for (const summaryOnlyId of ['CF-02', 'CF-03', 'CF-04', 'CF-06', 'CF-07', 'CF-11']) {
      const caseResult = report.results.find(result => result.caseId === summaryOnlyId)
      expect(caseResult?.passed).toBe(false)
      expect(caseResult?.factRecall).toBe(0)
    }

    // Harness-protected slots (system prompt, unread tool result, retained verbatim tail, recent-messages) still survive.
    const cf01 = report.results.find(result => result.caseId === 'CF-01')
    expect(cf01?.factResults.find(fact => fact.id === 'CF-01.system-workspace')?.passed).toBe(true)
    const cf08 = report.results.find(result => result.caseId === 'CF-08')
    expect(cf08?.passed).toBe(true)
    const cf09 = report.results.find(result => result.caseId === 'CF-09')
    expect(cf09?.factResults.find(fact => fact.id === 'CF-09.unread-digest-in-tail')?.passed).toBe(true)
    const cf10 = report.results.find(result => result.caseId === 'CF-10')
    expect(cf10?.factResults.find(fact => fact.id === 'CF-10.retained-tail-rollback')?.passed).toBe(true)
  })

  it('catches stale superseded decisions under staleDecisionEchoSummarizer on CF-05', async () => {
    const cf05 = COMPACTION_FIDELITY_EVAL_CASES.find(evalCase => evalCase.id === 'CF-05')
    if (cf05 === undefined) throw new Error('missing CF-05 eval case')

    const outcome = await runCompactionEvalCase(cf05, staleDecisionEchoSummarizer)
    expect(outcome.passed).toBe(false)
    expect(outcome.factResults.find(fact => fact.id === 'CF-05.active-port')?.passed).toBe(false)
    expect(outcome.factResults.find(fact => fact.id === 'CF-05.stale-port-absent')?.passed).toBe(false)
    expect(outcome.factResults.find(fact => fact.id === 'CF-05.stale-sync-absent')?.passed).toBe(false)
  })

  it('omits failed tool noise from <recent-messages> when includeFailedToolCalls=false', async () => {
    const cf08 = COMPACTION_FIDELITY_EVAL_CASES.find(evalCase => evalCase.id === 'CF-08')
    if (cf08 === undefined) throw new Error('missing CF-08 eval case')

    const excludeFailedCase = {
      ...cf08,
      id: 'CF-08-EXCLUDE',
      config: { ...cf08.config, includeFailedToolCalls: false },
      facts: [
        {
          id: 'CF-08-EXCLUDE.no-error-leak',
          slot: 'recent-messages' as const,
          description: 'Failed tool error is excluded when includeFailedToolCalls=false',
          pattern: 'ECONNREFUSED 10.24.0.8:5432',
          mustBeAbsent: true,
        },
      ],
    }
    const outcome = await runCompactionEvalCase(excludeFailedCase, offlineExtractiveOracleSummarizer)
    expect(outcome.passed).toBe(true)
  })

  it('fails closed without losing pre-compaction surface facts when a summarizer fails to shrink', async () => {
    const ctx = new Context()
    void new LlmRuntime(ctx)
    new PersistedSessionDataService(ctx)
    new SessionStore(ctx)
    new SessionProjectionRegistry(ctx)
    void new TokenMeter(ctx)
    ctx.llm.registerAdapter(['offline-eval-model'], new class extends LlmAdapter {
      override resolveModel(provider: string, model: string): Promise<LlmResolvedModelInfo> {
        return Promise.resolve({ provider, id: model, name: model, context: { contextWindow: 100_000 } })
      }

      override async * stream(): AsyncIterable<StreamChunk> {
        yield { type: 'finish', reason: { kind: 'stop' } }
      }
    }())

    class BloatedEngine extends BasicCompactionEngine {
      protected override async summarize(input: SummarizationInput): Promise<SummaryResult> {
        return {
          summary: bloatedNonShrinkingSummarizer(input, 1),
          provider: 'offline-eval-model',
          model: 'offline-eval-model',
        }
      }
    }

    const engine = new BloatedEngine(ctx, { quoteTokens: 0 })
    const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-fail-closed') })
    session.append('turn/start', { turn: 1 })
    session.append('system/message', {
      turn: 1,
      step: 1,
      message: createSystemMessage('SYSTEM_GUARD: preserve-all-on-error'),
    }, { surfaceOp: 'append' })
    session.append('user/message', createUserMessage({
      content: [{ type: 'text', text: 'CONSTRAINT: NEVER lose CRITICAL_FACT_ALPHA on failed compaction' }],
      source: { kind: 'user' },
    }), { surfaceOp: 'append' })
    session.append('step/start', { turn: 1, step: 1 })
    session.append('request/header', {
      header: { config: { provider: 'offline-eval-model', model: 'offline-eval-model' } },
      reason: 'initial',
    })
    session.append('assistant/message', {
      stream: [],
      turn: 1,
      step: 1,
      message: createMessage({
        role: 'assistant',
        content: [{ type: 'text', text: 'Recorded CRITICAL_FACT_ALPHA safely.' }],
        source: { kind: 'model', provider: 'offline-eval-model', model: 'offline-eval-model' },
      }),
    }, { surfaceOp: 'append' })
    session.append('step/end', { turn: 1, step: 1 })
    session.append('turn/end', { turn: 1, reason: { kind: 'completed' } })
    session.append('turn/start', { turn: 2 })

    const beforeNodes = [...session.surface.nodes]
    const evalAgent = {
      session,
      options: { provider: 'offline-eval-model', model: 'offline-eval-model' },
      model: { current: () => ({ provider: 'offline-eval-model', model: 'offline-eval-model' }) },
    } as unknown as Agent

    await expect(
      engine.compactRegion(beforeNodes[1]!, beforeNodes[beforeNodes.length - 1]!, evalAgent, new AbortController().signal),
    ).rejects.toThrow(/not smaller than the shadowed content/)

    // Surface remained untouched and the original fact is 100% preserved.
    expect([...session.surface.nodes]).toEqual(beforeNodes)
    const survivingText = session.deriveMessages()
      .flatMap(msg => msg.content)
      .map(block => block.type === 'text' ? block.text : '')
      .join('\n')
    expect(survivingText).toContain('CRITICAL_FACT_ALPHA')
  })
})
