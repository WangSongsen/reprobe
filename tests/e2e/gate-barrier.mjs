import { lstat } from 'node:fs/promises';
import { createConnection } from 'node:net';
import { join } from 'node:path';

// The controller arms one unpredictable run ID in a same-user private
// directory. Ordinary calls never consult the filesystem.
export async function waitForGateRelease(runId) {
  if (!/^run-e2e-gate-[A-Z2-7]{26}$/.test(runId)) return;
  const dir = join('/tmp', runId);
  const stat = await lstat(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o700) {
    throw new Error('invalid gate rendezvous directory');
  }
  await new Promise((resolve, reject) => {
    const socket = createConnection(join(dir, 'held.sock'));
    const timer = setTimeout(() => socket.destroy(new Error('gate release timed out')), 8000);
    socket.once('connect', () => socket.write('H'));
    socket.once('error', reject);
    socket.once('close', () => {
      clearTimeout(timer);
      reject(new Error('gate controller disconnected'));
    });
    socket.once('data', (bytes) => {
      if (bytes.equals(Buffer.from('R'))) resolve();
      else reject(new Error('invalid gate release'));
      socket.destroy();
    });
  });
}
