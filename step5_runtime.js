// Runs only inside the isolated n8n container. stdout is reserved for evidence.
const fs = require('node:fs');
const { spawn } = require('node:child_process');

process.umask(0o077);
const { key, password, ids } = JSON.parse(fs.readFileSync(0, 'utf8'));
const env = { ...process.env, N8N_ENCRYPTION_KEY: key, DB_POSTGRESDB_PASSWORD: password };
if (process.argv[1] === 'start') {
  const server = spawn('n8n', ['start'], { env, stdio: 'ignore' });
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => server.kill(signal));
  }
  server.on('error', () => { process.exitCode = 1; });
  server.on('exit', code => { process.exitCode = code ?? 1; });
} else {
  verify().catch(() => { process.exitCode = 1; });
}

async function verify() {
  const directory = fs.mkdtempSync('/tmp/restoreproof-');
  const output = directory + '/credentials.json';
  async function decrypt(selector, expectedIds) {
    try {
      const child = spawn('n8n', [
        'export:credentials', selector, '--decrypted', '--output=' + output,
      ], { env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 90000, killSignal: 'SIGKILL' });
      let decryptionFailed = false;
      for (const stream of [child.stdout, child.stderr]) {
        let tail = '';
        stream.setEncoding('utf8');
        stream.on('data', chunk => {
          const message = tail + chunk;
          decryptionFailed ||= /Credentials could not be decrypted/i.test(message);
          tail = message.slice(-64);
        });
      }
      const code = await new Promise((resolve, reject) => {
        child.on('error', reject);
        child.on('close', resolve);
      });
      if (code !== 0) {
        return code === 1 && decryptionFailed ? 'decryption_failed' : 'export_failed';
      }
      const records = JSON.parse(fs.readFileSync(output, 'utf8'));
      const remaining = new Set(expectedIds);
      return Array.isArray(records) && records.length === expectedIds.length &&
        records.every(record => record && remaining.delete(record.id) &&
          record.data && typeof record.data === 'object' && !Array.isArray(record.data))
        ? 'ok' : 'invalid_export';
    } catch {
      return 'invalid_export';
    } finally {
      fs.rmSync(output, { force: true });
    }
  }

  try {
    const outcome = await decrypt('--all', ids);
    const evidence = { outcome };
    if (outcome === 'ok') {
      evidence.success_count = ids.length;
    } else if (outcome === 'decryption_failed') {
      evidence.success_count = 0;
      evidence.failed_credential_ids = [];
      for (const id of ids) {
        const result = await decrypt('--id=' + id, [id]);
        if (result === 'ok') evidence.success_count++;
        if (result === 'decryption_failed') evidence.failed_credential_ids.push(id);
      }
    }
    process.stdout.write(JSON.stringify(evidence));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}
