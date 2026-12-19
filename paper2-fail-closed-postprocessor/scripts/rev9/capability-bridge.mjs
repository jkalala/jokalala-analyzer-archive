/**
 * Thread that talks to the signer child. The key is passed once in
 * workerData, then only the child keeps it. The parent waits on the
 * shared buffer and does not keep the key.
 */
import { spawn } from 'child_process'
import { createInterface } from 'readline'
import { workerData } from 'worker_threads'
import path from 'path'
import { fileURLToPath } from 'url'

const sab = workerData.sab
const state = new Int32Array(sab)
const bytes = Buffer.from(sab)
const script = path.join(path.dirname(fileURLToPath(import.meta.url)), 'capability-worker.mjs')
const child = spawn(process.execPath, [script], {
  env: { ...process.env, JOKALALA_CAPABILITY_KEY: workerData.key },
  stdio: ['pipe', 'pipe', 'ignore'],
})
workerData.key = ''
delete process.env.JOKALALA_CAPABILITY_KEY

const pending = []
createInterface({ input: child.stdout }).on('line', line => {
  const done = pending.shift()
  if (done) done(line)
})

function ask(line) {
  return new Promise(resolve => {
    pending.push(resolve)
    child.stdin.write(`${line}\n`)
  })
}

async function loop() {
  for (;;) {
    while (Atomics.load(state, 0) !== 1) {
      await new Promise(resolve => setTimeout(resolve, 5))
    }
    const n = bytes.readUInt32LE(4)
    const request = bytes.subarray(8, 8 + n).toString('utf8')
    let response = '{"ok":false}'
    try {
      response = await ask(request)
    } catch {
      response = '{"ok":false}'
    }
    const out = Buffer.from(response, 'utf8')
    out.copy(bytes, 8)
    bytes.writeUInt32LE(out.length, 4)
    Atomics.store(state, 0, 2)
    Atomics.notify(state, 0)
  }
}

loop()
