/** Decorative occupant for the Machines sidebar entry. */
import { IconGlobeOutlineRegular } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots/client'
import type {} from '@deepseek-ai/dsh-client-ui-sidebar/client'

/**
 * Render the globe glyph at the size the sidebar asks for.
 * @param props - sidebar icon share.
 * @returns decorative globe icon.
 */
export function MachinesIcon({ size }: PropsRuntime<'sidebar.panellist'>) {
  return <IconGlobeOutlineRegular size={size} />
}
