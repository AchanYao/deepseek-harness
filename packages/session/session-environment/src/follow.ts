/**
 * Which directories of a followed environment are a Session's other directories, decided from the registry's
 * current records. The module holds no state and performs no I/O.
 * @module
 */

import { brandString } from '@deepseek-ai/dsh-brand'
import type { EnvironmentId, WorkspaceRegistry } from '@deepseek-ai/dsh-workspace'
import { isRemoteDaemonResource, type RemoteDaemonEnvironmentResource } from './remote.ts'

/** The registry reads the plugin makes. */
export type EnvironmentSource = Pick<WorkspaceRegistry, 'environments' | 'resolveBySession'>

/**
 * List the local directories of the environment a Session follows besides the directory the Session started in.
 * Remote `daemon_dir` and `ephemeral_sandbox` resources are excluded so callers never invoke local `fs.stat` on them.
 * @param registry - the saved environments, or undefined where no workspace registry is mounted.
 * @param id - the environment the Session's log names.
 * @param cwd - the directory the Session's header records, or undefined when it records none.
 * @returns the local directories in the environment's order; empty without a registry and for an environment the
 *   registry no longer stores.
 */
export function otherDirectories(registry: EnvironmentSource | undefined, id: string, cwd: string | undefined): string[] {
  const environment = registry?.environments.get(brandString<EnvironmentId>(id))
  if (environment === undefined) return []
  return environment.resources
    .filter(resource => !isRemoteDaemonResource(resource))
    .map(resource => resource.path)
    .filter(path => path !== cwd)
}

/**
 * List any remote `daemon_dir` or `ephemeral_sandbox` resources belonging to the environment a Session follows.
 * @param registry - the saved environments, or undefined where no workspace registry is mounted.
 * @param id - the environment the Session's log names.
 * @returns remote daemon directory resources in the environment's order.
 */
export function remoteDirectories(
  registry: EnvironmentSource | undefined,
  id: string,
): RemoteDaemonEnvironmentResource[] {
  const environment = registry?.environments.get(brandString<EnvironmentId>(id))
  if (environment === undefined) return []
  const remote: RemoteDaemonEnvironmentResource[] = []
  for (const resource of environment.resources) {
    if (isRemoteDaemonResource(resource)) {
      remote.push(resource)
    }
  }
  return remote
}
