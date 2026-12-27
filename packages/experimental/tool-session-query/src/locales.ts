/**
 * Localized approval copy for cross-workspace session query access.
 *
 * @module @deepseek-ai/dsh-tool-session-query/locales
 */

/** The four single-session query tools that can request cross-workspace approval. */
export type CrossWorkspaceQueryToolName =
  | 'session_event_read'
  | 'session_event_search'
  | 'session_trace'
  | 'session_event_trace'

/** Localized text map compatible with DSH client locale resolution. */
export interface LocalizedApprovalText {
  readonly en: string
  readonly [locale: string]: string
}

/** Audit and localized UI presentation for one cross-workspace approval prompt. */
export interface CrossWorkspaceApprovalCopy {
  readonly reason: string
  readonly displayReason: LocalizedApprovalText
  readonly displayDetail: LocalizedApprovalText
  readonly allowSessionLabel: LocalizedApprovalText
}

interface LocaleMessages {
  readonly question: Readonly<Record<CrossWorkspaceQueryToolName, string>>
  readonly detail: (sessionLabel: string, workspaceLabel: string) => string
  readonly noWorkspace: string
  readonly allowWorkspaceForSession: string
  readonly allowTargetForSession: string
}

const en: LocaleMessages = {
  question: {
    session_event_read: 'Allow reading an event from an external workspace session?',
    session_event_search: 'Allow searching events in an external workspace session?',
    session_trace: 'Allow viewing lineage of an external workspace session?',
    session_event_trace: 'Allow tracing event relationships in an external workspace session?',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `Target session: ${sessionLabel}\nTarget workspace: ${workspaceLabel}`,
  noWorkspace: '(no workspace)',
  allowWorkspaceForSession: 'Allow workspace for session',
  allowTargetForSession: 'Allow session for this session',
}

const zh: LocaleMessages = {
  question: {
    session_event_read: '允许读取外部工作区的会话事件吗？',
    session_event_search: '允许搜索外部工作区的会话事件吗？',
    session_trace: '允许查看外部工作区的会话谱系吗？',
    session_event_trace: '允许查看外部工作区的事件关系吗？',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `目标会话：${sessionLabel}\n目标工作区：${workspaceLabel}`,
  noWorkspace: '（无工作区）',
  allowWorkspaceForSession: '本会话放行此工作区',
  allowTargetForSession: '本会话放行此会话',
}

const ja: LocaleMessages = {
  question: {
    session_event_read: '外部ワークスペースのセッションイベントの読み取りを許可しますか？',
    session_event_search: '外部ワークスペースのセッションイベントの検索を許可しますか？',
    session_trace: '外部ワークスペースのセッション系統の表示を許可しますか？',
    session_event_trace: '外部ワークスペースのイベント関係の追跡を許可しますか？',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `対象セッション: ${sessionLabel}\n対象ワークスペース: ${workspaceLabel}`,
  noWorkspace: '(ワークスペースなし)',
  allowWorkspaceForSession: 'このセッションでこのワークスペースを許可',
  allowTargetForSession: 'このセッションでこの対象を許可',
}

const es: LocaleMessages = {
  question: {
    session_event_read: '¿Permitir leer un evento de una sesión en un espacio de trabajo externo?',
    session_event_search: '¿Permitir buscar eventos en una sesión de un espacio de trabajo externo?',
    session_trace: '¿Permitir consultar el linaje de una sesión en un espacio de trabajo externo?',
    session_event_trace: '¿Permitir rastrear relaciones de eventos en una sesión de un espacio de trabajo externo?',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `Sesión de destino: ${sessionLabel}\nEspacio de trabajo: ${workspaceLabel}`,
  noWorkspace: '(sin espacio de trabajo)',
  allowWorkspaceForSession: 'Permitir este espacio en la sesión',
  allowTargetForSession: 'Permitir este destino en la sesión',
}

const fr: LocaleMessages = {
  question: {
    session_event_read: 'Autoriser la lecture d’un événement d’une session d’un espace de travail externe ?',
    session_event_search: 'Autoriser la recherche d’événements dans une session d’un espace de travail externe ?',
    session_trace: 'Autoriser la consultation de la lignée d’une session d’un espace de travail externe ?',
    session_event_trace: 'Autoriser le suivi des relations d’événements dans une session d’un espace de travail externe ?',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `Session cible : ${sessionLabel}\nEspace de travail cible : ${workspaceLabel}`,
  noWorkspace: '(aucun espace de travail)',
  allowWorkspaceForSession: 'Autoriser cet espace pour la session',
  allowTargetForSession: 'Autoriser cette cible pour la session',
}

const de: LocaleMessages = {
  question: {
    session_event_read: 'Lesen eines Ereignisses aus einer Sitzung in einem externen Arbeitsbereich zulassen?',
    session_event_search: 'Durchsuchen von Ereignissen in einer Sitzung in einem externen Arbeitsbereich zulassen?',
    session_trace: 'Anzeigen der Abstammung einer Sitzung in einem externen Arbeitsbereich zulassen?',
    session_event_trace: 'Nachverfolgen von Ereignisbeziehungen in einer Sitzung in einem externen Arbeitsbereich zulassen?',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `Zielsitzung: ${sessionLabel}\nZielarbeitsbereich: ${workspaceLabel}`,
  noWorkspace: '(kein Arbeitsbereich)',
  allowWorkspaceForSession: 'Arbeitsbereich für diese Sitzung zulassen',
  allowTargetForSession: 'Ziel für diese Sitzung zulassen',
}

const ru: LocaleMessages = {
  question: {
    session_event_read: 'Разрешить чтение события из сессии внешнего рабочего пространства?',
    session_event_search: 'Разрешить поиск событий в сессии внешнего рабочего пространства?',
    session_trace: 'Разрешить просмотр родословной сессии внешнего рабочего пространства?',
    session_event_trace: 'Разрешить отслеживание связей событий в сессии внешнего рабочего пространства?',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `Целевая сессия: ${sessionLabel}\nЦелевое рабочее пространство: ${workspaceLabel}`,
  noWorkspace: '(без рабочего пространства)',
  allowWorkspaceForSession: 'Разрешить эту область на сессию',
  allowTargetForSession: 'Разрешить эту цель на сессию',
}

const pt: LocaleMessages = {
  question: {
    session_event_read: 'Permitir a leitura de um evento de uma sessão em um espaço de trabalho externo?',
    session_event_search: 'Permitir a busca de eventos em uma sessão de um espaço de trabalho externo?',
    session_trace: 'Permitir a visualização da linhagem de uma sessão em um espaço de trabalho externo?',
    session_event_trace: 'Permitir o rastreamento de relações de eventos em uma sessão de um espaço de trabalho externo?',
  },
  detail: (sessionLabel, workspaceLabel) =>
    `Sessão de destino: ${sessionLabel}\nEspaço de trabalho: ${workspaceLabel}`,
  noWorkspace: '(sem espaço de trabalho)',
  allowWorkspaceForSession: 'Permitir este espaço nesta sessão',
  allowTargetForSession: 'Permitir este alvo nesta sessão',
}

const LOCALES = { en, zh, ja, es, fr, de, ru, pt } as const

function buildLocalizedText(render: (locale: LocaleMessages) => string): LocalizedApprovalText {
  return {
    en: render(LOCALES.en),
    zh: render(LOCALES.zh),
    ja: render(LOCALES.ja),
    es: render(LOCALES.es),
    fr: render(LOCALES.fr),
    de: render(LOCALES.de),
    ru: render(LOCALES.ru),
    pt: render(LOCALES.pt),
  }
}

/**
 * Build audit and localized presentation text for one cross-workspace session query approval.
 * @param params - tool name, target session id, optional title, and optional target workspace path.
 * @returns English audit reason plus localized headline, target details, and session-allow label.
 */
export function crossWorkspaceApprovalCopy(params: {
  readonly toolName: CrossWorkspaceQueryToolName
  readonly targetId: string
  readonly targetTitle?: string
  readonly targetCwd?: string
}): CrossWorkspaceApprovalCopy {
  const trimmedTitle = params.targetTitle?.trim()
  const sessionLabel = trimmedTitle !== undefined && trimmedTitle.length > 0
    ? `${trimmedTitle} (${params.targetId})`
    : params.targetId
  const auditWorkspace = params.targetCwd ?? '(no workspace)'
  const hasWorkspace = params.targetCwd !== undefined
  return {
    reason: `Allow ${params.toolName} to access external session ${sessionLabel} in workspace ${auditWorkspace}`,
    displayReason: buildLocalizedText(locale => locale.question[params.toolName]),
    displayDetail: buildLocalizedText(locale => locale.detail(sessionLabel, params.targetCwd ?? locale.noWorkspace)),
    allowSessionLabel: buildLocalizedText(locale =>
      hasWorkspace ? locale.allowWorkspaceForSession : locale.allowTargetForSession),
  }
}
