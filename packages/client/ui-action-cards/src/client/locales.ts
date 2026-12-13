/** English card frame, fallback and settings copy. */
export const en = {
  expandBrief: 'Show more', collapseBrief: 'Show less',
  dismiss: 'Not now', dismissed: 'Dismissed',
  preparing: 'Preparing action…', preparingHint: 'Ready once generation finishes',
  recorded: 'Action recorded',
  processing: 'In progress',
  failed: 'Action failed',
  unavailable: 'The request to dismiss this card was declined.',
  unconfirmed: 'Result not confirmed. Check the outcome before taking further action.',
  transport: 'No reply received. Reconnect to check the result.',
  review: 'Check result',
  record: 'Action: {action} · Recorded status: {phase}',
  reviewHint: 'Reopen this conversation to check the latest status on this card. If the result is still unclear, check it in the plugin.',
  'settings.title': 'Personalized recommendations',
  'settings.description': 'Shows recommendation cards below the answer for what you want from DSH',
  'settings.details': 'When you want a page or small tool you can keep, it proposes a new personalized page, built in the background after you click Create; when you ask how to do something in this app or say a capability is missing, it recommends the built-in plugin that provides it, turned on when you click Enable.',
  'settings.detailsLabel': 'About personalized recommendations',
  'settings.error': 'Could not save. Please try again.',
}

/** Keys shared by every dictionary. */
export type ActionCardKey = keyof typeof en

/** Chinese card frame, fallback and settings copy. */
export const zh: Record<ActionCardKey, string> = {
  expandBrief: '展开', collapseBrief: '收起',
  dismiss: '暂不需要', dismissed: '已忽略',
  preparing: '正在整理操作提案…', preparingHint: '生成完成后即可操作',
  recorded: '已有操作记录',
  processing: '处理中',
  failed: '操作失败',
  unavailable: '忽略这张卡片的请求被拒绝',
  unconfirmed: '结果待核对，请先确认实际结果再操作',
  transport: '未收到回复，结果待核对，请重新连接',
  review: '核对结果',
  record: '操作：{action} · 记录状态：{phase}',
  reviewHint: '重新打开本会话，查看这张卡片的最新状态。若仍无法确认，请到对应插件中核对实际结果',
  'settings.title': '个性化推荐',
  'settings.description': '针对你对 DSH 的个性化需求，在回答下方展示推荐卡片',
  'settings.details': '想要能长期使用的页面或小工具时，提议新增个性化页面，点击创建后在后台生成；问到本应用怎么做某件事或缺少某项能力时，推荐对应的内置插件，点击启用后开启。',
  'settings.detailsLabel': '个性化推荐说明',
  'settings.error': '保存失败，请重试',
}

/** Japanese card frame, fallback and settings copy. */
export const ja: Record<ActionCardKey, string> = {
  expandBrief: 'すべて表示', collapseBrief: '折りたたむ',
  dismiss: '今はしない', dismissed: '却下済み',
  preparing: '操作を準備中…', preparingHint: '生成が完了すると操作できます',
  recorded: '操作の記録があります',
  processing: '処理中',
  failed: '操作に失敗しました',
  unavailable: 'このカードを閉じるリクエストは拒否されました。',
  unconfirmed: '結果は未確認です。次の操作の前に結果を確認してください。',
  transport: '応答がありません。再接続して結果を確認してください。',
  review: '結果を確認',
  record: '操作：{action} · 記録された状態：{phase}',
  reviewHint: 'この会話を開き直し、カードの最新の状態を確認してください。結果が不明な場合は、該当のプラグインで確認してください。',
  'settings.title': 'パーソナライズされたおすすめ',
  'settings.description': 'DSH に対するあなた個人のニーズに合わせて、回答の下におすすめカードを表示します',
  'settings.details': '長く使えるページや小さなツールが欲しいときは新しいパーソナルページを提案し、「作成」をクリックするとバックグラウンドで生成します。このアプリで何かをする方法を尋ねたときや機能が足りないと言ったときは、それを提供する内蔵プラグインを推薦し、「有効にする」をクリックすると有効になります。',
  'settings.detailsLabel': 'パーソナライズされたおすすめについて',
  'settings.error': '保存できませんでした。再試行してください。',
}

/** Spanish card frame, fallback and settings copy. */
export const es: Record<ActionCardKey, string> = {
  expandBrief: 'Mostrar más', collapseBrief: 'Mostrar menos',
  dismiss: 'Ahora no', dismissed: 'Descartado',
  preparing: 'Preparando acción…', preparingHint: 'Disponible al finalizar la generación',
  recorded: 'Acción registrada',
  processing: 'En curso',
  failed: 'La acción falló',
  unavailable: 'Se rechazó la solicitud de descartar esta tarjeta.',
  unconfirmed: 'Resultado sin confirmar. Compruébalo antes de continuar.',
  transport: 'No se recibió respuesta. Vuelve a conectarte para comprobar el resultado.',
  review: 'Comprobar resultado',
  record: 'Acción: {action} · Estado registrado: {phase}',
  reviewHint: 'Vuelve a abrir esta conversación para ver el estado actualizado de la tarjeta. Si el resultado sigue sin estar claro, compruébalo en el complemento.',
  'settings.title': 'Recomendaciones personalizadas',
  'settings.description': 'Muestra tarjetas de recomendación debajo de la respuesta para tus necesidades personalizadas en DSH',
  'settings.details': 'Cuando quieres una página o una pequeña herramienta para conservar, propone una nueva página personalizada, que se genera en segundo plano al hacer clic en Crear; cuando preguntas cómo hacer algo en esta aplicación o dices que falta una función, recomienda el complemento integrado que la ofrece, que se activa al hacer clic en Habilitar.',
  'settings.detailsLabel': 'Acerca de las recomendaciones personalizadas',
  'settings.error': 'No se pudo guardar. Por favor inténtalo de nuevo.',
}

/** French card frame, fallback and settings copy. */
export const fr: Record<ActionCardKey, string> = {
  expandBrief: 'Afficher plus', collapseBrief: 'Afficher moins',
  dismiss: 'Pas maintenant', dismissed: 'Ignoré',
  preparing: "Préparation de l'action…", preparingHint: 'Disponible une fois la génération terminée',
  recorded: 'Action enregistrée',
  processing: 'En cours',
  failed: 'Échec de l’action',
  unavailable: 'La demande de masquer cette carte a été refusée.',
  unconfirmed: 'Résultat non confirmé. Vérifiez-le avant de continuer.',
  transport: 'Aucune réponse reçue. Reconnectez-vous pour vérifier le résultat.',
  review: 'Vérifier le résultat',
  record: 'Action : {action} · État enregistré : {phase}',
  reviewHint: 'Rouvrez cette conversation pour consulter le dernier état de la carte. Si le résultat reste incertain, vérifiez-le dans le plugin.',
  'settings.title': 'Recommandations personnalisées',
  'settings.description': 'Affiche des cartes de recommandation sous la réponse pour vos besoins personnalisés dans DSH',
  'settings.details': 'Lorsque vous voulez une page ou un petit outil à conserver, propose une nouvelle page personnalisée, générée en arrière-plan après un clic sur Créer ; lorsque vous demandez comment faire quelque chose dans cette application ou signalez qu’une fonctionnalité manque, recommande le plugin intégré qui la fournit, activé lorsque vous cliquez sur Activer.',
  'settings.detailsLabel': 'À propos des recommandations personnalisées',
  'settings.error': "Impossible d'enregistrer. Veuillez réessayer.",
}

/** German card frame, fallback and settings copy. */
export const de: Record<ActionCardKey, string> = {
  expandBrief: 'Mehr anzeigen', collapseBrief: 'Weniger anzeigen',
  dismiss: 'Nicht jetzt', dismissed: 'Verworfen',
  preparing: 'Aktion wird vorbereitet…', preparingHint: 'Nach Abschluss der Generierung verfügbar',
  recorded: 'Aktion erfasst',
  processing: 'In Bearbeitung',
  failed: 'Aktion fehlgeschlagen',
  unavailable: 'Die Anfrage zum Verwerfen dieser Karte wurde abgelehnt.',
  unconfirmed: 'Ergebnis nicht bestätigt. Prüfen Sie es, bevor Sie fortfahren.',
  transport: 'Keine Antwort erhalten. Stellen Sie die Verbindung wieder her, um das Ergebnis zu prüfen.',
  review: 'Ergebnis prüfen',
  record: 'Aktion: {action} · Erfasster Status: {phase}',
  reviewHint: 'Öffnen Sie diese Unterhaltung erneut, um den aktuellen Kartenstatus zu sehen. Ist das Ergebnis noch unklar, prüfen Sie es im Plugin.',
  'settings.title': 'Personalisierte Empfehlungen',
  'settings.description': 'Zeigt für Ihre individuellen Anforderungen an DSH Empfehlungskarten unter der Antwort an',
  'settings.details': 'Wenn Sie eine Seite oder ein kleines Tool zur dauerhaften Nutzung möchten, wird eine neue personalisierte Seite vorgeschlagen, die nach einem Klick auf Erstellen im Hintergrund erstellt wird; wenn Sie fragen, wie etwas in dieser App geht, oder sagen, dass eine Funktion fehlt, wird das integrierte Plugin empfohlen, das sie bereitstellt, und nach einem Klick auf Aktivieren eingeschaltet.',
  'settings.detailsLabel': 'Über personalisierte Empfehlungen',
  'settings.error': 'Konnte nicht gespeichert werden. Bitte versuchen Sie es erneut.',
}

/** Russian card frame, fallback and settings copy. */
export const ru: Record<ActionCardKey, string> = {
  expandBrief: 'Показать больше', collapseBrief: 'Показать меньше',
  dismiss: 'Не сейчас', dismissed: 'Отклонено',
  preparing: 'Подготовка действия…', preparingHint: 'Доступно после завершения генерации',
  recorded: 'Действие записано',
  processing: 'Выполняется',
  failed: 'Не удалось выполнить действие',
  unavailable: 'Запрос на скрытие карточки отклонён.',
  unconfirmed: 'Результат не подтверждён. Проверьте его, прежде чем продолжить.',
  transport: 'Ответ не получен. Подключитесь снова, чтобы проверить результат.',
  review: 'Проверить результат',
  record: 'Действие: {action} · Записанный статус: {phase}',
  reviewHint: 'Откройте этот чат заново, чтобы увидеть актуальный статус карточки. Если результат по-прежнему неясен, проверьте его в плагине.',
  'settings.title': 'Персональные рекомендации',
  'settings.description': 'Показывает карточки рекомендаций под ответом с учетом ваших индивидуальных потребностей в DSH',
  'settings.details': 'Когда вам нужна страница или небольшой инструмент для постоянного использования, предлагает новую персональную страницу, которая создается в фоне после нажатия «Создать»; когда вы спрашиваете, как что-то сделать в этом приложении, или говорите, что не хватает какой-то возможности, рекомендует встроенный плагин, который ее предоставляет, и включает его после нажатия «Включить».',
  'settings.detailsLabel': 'О персональных рекомендациях',
  'settings.error': 'Не удалось сохранить. Пожалуйста, попробуйте еще раз.',
}

/** Portuguese card frame, fallback and settings copy. */
export const pt: Record<ActionCardKey, string> = {
  expandBrief: 'Mostrar mais', collapseBrief: 'Mostrar menos',
  dismiss: 'Agora não', dismissed: 'Dispensado',
  preparing: 'Preparando ação…', preparingHint: 'Disponível ao concluir a geração',
  recorded: 'Ação registrada',
  processing: 'Em andamento',
  failed: 'A ação falhou',
  unavailable: 'A solicitação para dispensar este cartão foi recusada.',
  unconfirmed: 'Resultado não confirmado. Confira o resultado antes de continuar.',
  transport: 'Nenhuma resposta recebida. Reconecte-se para conferir o resultado.',
  review: 'Conferir resultado',
  record: 'Ação: {action} · Status registrado: {phase}',
  reviewHint: 'Reabra esta conversa para ver o status atual do cartão. Se ainda houver dúvidas, confira o resultado no plug-in.',
  'settings.title': 'Recomendações personalizadas',
  'settings.description': 'Mostra cartões de recomendação abaixo da resposta para suas necessidades personalizadas no DSH',
  'settings.details': 'Quando você quer uma página ou uma pequena ferramenta para manter, propõe uma nova página personalizada, gerada em segundo plano depois que você clica em Criar; quando você pergunta como fazer algo neste aplicativo ou diz que falta um recurso, recomenda o plug-in integrado que o oferece, ativado quando você clica em Ativar.',
  'settings.detailsLabel': 'Sobre as recomendações personalizadas',
  'settings.error': 'Não foi possível salvar. Por favor, tente novamente.',
}
