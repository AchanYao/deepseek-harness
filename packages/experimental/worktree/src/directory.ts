/** Static child program for exclusive checkout-directory allocation inside the process sandbox. */

/**
 * The child receives the configured root and destination as literal argv. Existing roots retain
 * their files, and any pool lacking a .gitignore receives the self-ignoring one idempotently.
 */
export const PREPARE_DIRECTORY = `
import fs from 'node:fs/promises';
import path from 'node:path';
async function main() {
  const [root, destination] = process.argv.slice(1);
  await fs.mkdir(path.dirname(root), { recursive: true });
  try {
    await fs.mkdir(root);
  } catch (error) {
    if (error.code !== 'EEXIST' || !(await fs.stat(root)).isDirectory()) throw error;
  }
  try {
    await fs.writeFile(path.join(root, '.gitignore'), '*\\n', { flag: 'wx' });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  await fs.mkdir(path.dirname(destination), { recursive: true });
  await fs.mkdir(destination);
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
`
