/**
 * 端到端：**真连一次中继**（host 与 client 两个进程）。
 *
 * ## 为什么这条必须存在
 *
 * 其余所有测试都在单进程里，靠 harness 造出来的 socket 说话。
 * 而这条链路上最难的那几处 —— Noise 握手、relay 密文往返、RPC 路由 ——
 * **只有在两个真实进程隔着网络说话时才会暴露**：
 *
 *     · 握手参数反了（prologue 顺序）
 *     · 解出来的消息当数组迭代
 *     · rpc 的 method 在 payload 里而读了顶层
 *     · hello.ack 少了六个必填字段
 *
 * 这四处全都是**真连才发现的**，而它们一个都没被单进程测试抓到。
 *
 * ## 它自己起中继
 *
 * 不连 dsh.g41.moe —— 那会让测试依赖生产环境。
 * 测试自己起一个本地中继实例，跑完就关。
 */
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'

const RELAY_DIR = new URL('../../dsh-webauthn-server', import.meta.url).pathname
const ACCOUNT = 'e2e@local.test'
const PASSWORD = 'e2e-only-' + Math.random().toString(36).slice(2)
const PORT = 18999
const BASE = `http://127.0.0.1:${PORT}`

let relay

before(async () => {
  const dir = mkdtempSync(join(tmpdir(), 'e2e-relay-'))
  relay = spawn(process.execPath, ['src/main.js'], {
    cwd: RELAY_DIR,
    env: {
      ...process.env,
      PORT: String(PORT),
      BIND: '127.0.0.1',
      STRIP_PREFIX: '',
      CREDENTIALS_PATH: join(dir, 'creds.json'),
      // **登记表也要指到临时目录** —— 它现在落盘了，不指的话会写进
      // 中继仓库的 ./data/devices.json，而那是生产文件。
      DSH_DEVICE_STORE: join(dir, 'devices.json'),
      // **测试里必须开密码登录** —— 那是这套脚本拿 token 的唯一方式。
      PROBE_ACCOUNT: ACCOUNT,
      PROBE_PASSWORD: PASSWORD,
      RP_ID: 'localhost',
      RP_ORIGIN: BASE,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  relay.stderr.on('data', (d) => process.stderr.write(`[relay] ${d}`))

  // 等它真的起来 —— 打 /health 而不是 sleep 一个固定值。
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`${BASE}/health`)
      if (res.ok) return
    } catch { /* 还没起来 */ }
    await sleep(250)
  }
  throw new Error('中继没有在 15 秒内起来')
})

after(async () => {
  relay?.kill('SIGTERM')
  // 给进程一点时间优雅退出，超过就硬杀。
  await sleep(500)
  if (relay?.exitCode === null) relay.kill('SIGKILL')
})

/** 跑一个探针进程，收集它的输出。 */
function runProbe(env, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['scripts/probe-client.mjs'], {
      cwd: new URL('..', import.meta.url).pathname,
      env: { ...process.env, RELAY_URL: BASE, RELAY_ACCOUNT: ACCOUNT, RELAY_PASSWORD: PASSWORD, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    child.stdout.on('data', (d) => { out += d })
    child.stderr.on('data', (d) => { out += d })
    const timer = setTimeout(() => { child.kill('SIGKILL'); reject(new Error(`探针超时\n${out}`)) }, timeoutMs)
    child.on('exit', (code) => { clearTimeout(timer); resolve({ code, out }) })
  })
}

test('host 与 client 两个进程隔着中继走完 Noise 与一条 RPC', async () => {
  // host 先起，它会一直等待（探针脚本就是这么设计的）。
  const hostRun = runProbe({ HOST: '1' }, 35_000)
  // 等它连上中继
  await sleep(3000)

  const client = await runProbe({})
  assert.equal(client.code, 0, `client 失败：\n${client.out}`)

  // **断言看的是输出里的证据链**，不是「退出码 0」。
  // 那四行合起来才说明整条路走通了。
  assert.match(client.out, /已确认 host 在线/, '没查到 host')
  assert.match(client.out, /host 已接受/, 'connect.accepted 没到')
  assert.match(client.out, /Noise 握手完成/, 'Noise 失败了')
  assert.match(client.out, /rpc\.response/, 'RPC 没有往返成功')
  assert.match(client.out, /capabilities/, '能力表没回来')

  await hostRun.catch(() => undefined) // host 是被超时杀掉的，那是预期
})
