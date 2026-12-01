/**
 * 最小连通性验证：**能连上中继、收到 hello.ack**。
 *
 * 不接插件、不做 Noise、不需要 client —— 它只验一件事：
 * 我们的 host 身份能不能被中继认下来。
 *
 * ## 为什么要先做这一步
 *
 * 连接器写完了但**一次都没真的连过**。而后面所有事情（Noise、RPC、
 * dsh-go）都建立在「能连上」之上。**先拿到这一个证据，再往上走。**
 *
 * 用法：
 *     node scripts/probe-connect.mjs
 */
import { generateKeyPair, toBase64Url } from '../vendor/crypto/dist/index.js'
import { HostConnector } from '../src/connector.js'

const RELAY = process.env.RELAY_URL ?? 'https://dsh.g41.moe'
const ACCOUNT = process.env.RELAY_ACCOUNT
const PASSWORD = process.env.RELAY_PASSWORD

if (!ACCOUNT || !PASSWORD) {
  console.error('需要 RELAY_ACCOUNT 与 RELAY_PASSWORD')
  process.exit(2)
}

const log = (message, detail) => console.log(`[probe] ${message}`, detail ?? '')

async function main() {
  // ① 身份密钥对。**这就是这台机器在这套协议里的名字** ——
  // 中继用它认人，Noise 用它做握手。
  const pair = generateKeyPair()
  // **generateKeyPair 返回的已经是 base64url 字符串**（2026-11-28 踩到）：
  // 再 toBase64Url 一次会变成 58 字符，而 requireKey 解出来是「字符串的字节」——
  // 报错是「must be a 32-byte X25519 key」，但真正的原因是**多编了一次**。
  const identity = { privateKey: pair.privateKey, publicKey: pair.publicKey }
  const deviceId = process.env.DEVICE_ID ?? '01JGXQ0000000000000000PROBE'

  // ② 登录
  const loginRes = await fetch(`${RELAY}/api/webauthn/login/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: ACCOUNT, password: PASSWORD }),
  })
  if (!loginRes.ok) {
    console.error('登录失败', loginRes.status, (await loginRes.text()).slice(0, 200))
    process.exit(1)
  }
  const login = await loginRes.json()
  log('已登录', { displayName: login.displayName })

  // ③ 设备登记 —— 中继靠这张表在 hello 时认人
  const regRes = await fetch(`${RELAY}/api/webauthn/devices`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${login.token}` },
    body: JSON.stringify({
      v: 1,
      device: {
        deviceId,
        name: 'probe',
        role: 'host',
        platform: 'linux',
        identityKey: identity.publicKey,
      },
    }),
  })
  if (!regRes.ok) {
    console.error('登记失败', regRes.status, (await regRes.text()).slice(0, 300))
    process.exit(1)
  }
  const reg = await regRes.json()
  log('已登记', { deviceId })

  // ④ 连 WS
  const connector = new HostConnector({
    relayUrl: RELAY,
    deviceId,
    accessToken: reg.accessToken,
    identity,
    log,
  })
  await connector.connect()
  log('✔ hello.ack 收到 —— 这条链路成立')

  // **主动断开**：这个脚本只是探针，不该留一条常驻连接。
  connector.socket?.close()
  process.exit(0)
}

main().catch((error) => {
  console.error('探针失败:', error?.message ?? error)
  process.exit(1)
})
