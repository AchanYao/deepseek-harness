/** `machines` namespace dictionaries. */

/** Dictionary namespace owned by this plugin. */
export const NS = 'machines'

/** Simplified Chinese dictionary (the key-set source of truth). */
export const zh = {
  'panel': '机器',
  'title': '机器',
  'subtitle': '查看已配对的电脑，确认配对码，或生成加入命令。',
  'refresh': '刷新',
  'loading': '正在加载机器…',
  'loadError': '无法加载机器列表。',
  'empty': '还没有机器。生成加入命令，在要配对的电脑上运行。',
  'retry': '重试',
  'joinTitle': '加入一台机器',
  'joinHint': '命令只在这里出现一次。在那台电脑上运行它，然后回到这里确认配对码。',
  'joinName': '显示名称',
  'joinNamePlaceholder': '例如办公室电脑',
  'joinGenerate': '生成加入命令',
  'joinWorking': '正在生成…',
  'joinCommandLabel': '加入命令',
  'joinCopy': '复制命令',
  'joinCopied': '已复制',
  'joinGuidance': '终端会打印一组 4 段十六进制配对码。它出现在下面的列表后，核对一致再确认。拒绝会取消这次配对。',
  'status.online': '在线',
  'status.offline': '离线',
  'status.draining': '正在排空',
  'status.pending_pairing': '等待配对',
  'status.pending_sas': '待确认',
  'status.revoked': '已解除',
  'status.archived': '已归档',
  'rtt': '延迟',
  'rttUnknown': '延迟未知',
  'needsConfirm': '待确认配对码',
  'sasHint': '核对本机终端上的同一组配对码，再确认。',
  'confirm': '确认配对',
  'confirming': '正在确认…',
  'reject': '拒绝',
  'rejecting': '正在拒绝…',
  'unpair': '解除配对',
  'unpairArmed': '确认解除配对',
  'unpairCancel': '取消',
  'unpairing': '正在解除…',
  'actionError': '操作失败。',
  'machineId': '机器编号',
} as const

/** English dictionary, key-identical to the Chinese source of truth. */
export const en: Record<MachinesKey, string> = {
  'panel': 'Machines',
  'title': 'Machines',
  'subtitle': 'See paired computers, confirm the pairing code, or generate a join command.',
  'refresh': 'Refresh',
  'loading': 'Loading machines…',
  'loadError': 'Could not load machines.',
  'empty': 'No machines yet. Generate a join command and run it on the computer you want to pair.',
  'retry': 'Retry',
  'joinTitle': 'Add a machine',
  'joinHint': 'The command is shown once. Run it on that computer, then come back here and confirm the pairing code.',
  'joinName': 'Display name',
  'joinNamePlaceholder': 'Office computer',
  'joinGenerate': 'Generate join command',
  'joinWorking': 'Generating…',
  'joinCommandLabel': 'Join command',
  'joinCopy': 'Copy command',
  'joinCopied': 'Copied',
  'joinGuidance': 'The terminal prints a pairing code in four hex groups. When that machine shows up below, confirm only if the codes match. Reject cancels this pairing.',
  'status.online': 'Online',
  'status.offline': 'Offline',
  'status.draining': 'Draining',
  'status.pending_pairing': 'Waiting to pair',
  'status.pending_sas': 'Pending',
  'status.revoked': 'Unpaired',
  'status.archived': 'Archived',
  'rtt': 'Latency',
  'rttUnknown': 'Latency unknown',
  'needsConfirm': 'Pairing code needs confirmation',
  'sasHint': 'Check that the same code is on that computer’s terminal, then confirm.',
  'confirm': 'Confirm pairing',
  'confirming': 'Confirming…',
  'reject': 'Reject',
  'rejecting': 'Rejecting…',
  'unpair': 'Unpair',
  'unpairArmed': 'Confirm unpair',
  'unpairCancel': 'Cancel',
  'unpairing': 'Unpairing…',
  'actionError': 'That action failed.',
  'machineId': 'Machine ID',
}

/** Locale key owned by this dictionary. */
export type MachinesKey = keyof typeof zh

/** Locales without a dedicated translation reuse English. */
export const ja: Record<MachinesKey, string> = en
export const es: Record<MachinesKey, string> = en
export const fr: Record<MachinesKey, string> = en
export const de: Record<MachinesKey, string> = en
export const ru: Record<MachinesKey, string> = en
export const pt: Record<MachinesKey, string> = en
