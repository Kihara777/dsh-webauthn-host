/**
 * 最小测试客户端 —— 验证 host 侧那条路径真的能走通。
 *
 * ## 它是什么
 *
 * 一个「假的 dsh-go」：登录、登记成 client、连 host、走 Noise、
 * 问一条 RPC。**它的唯一目的是证明链路，不是给用户用的。**
 *
 * ## 密码登录只是开发期的手段
 *
 * 设计里不该有密码登录 —— 那是 2026-11-28 她确认的：
 * **验证流程跑通之后要移除。** 这个脚本与中继里那段 PROBE_* 一起走。
 *
 * 用法（host 与 client 必须同时跑）：
 *     HOST=1 node scripts/probe-client.mjs    # 一个窗口
 *     node scripts/probe-client.mjs           # 另一个窗口
 */
import WebSocket from 'ws'
import { generateKeyPair, toBase64Url, fromBase64Url } from '../vendor/crypto/dist/index.js'
import { NoiseIkSession, createNoisePrologue } from '../vendor/crypto/dist/index.js'
import {
  createControlFrame,
  encodeRelayDataFrame,
  decodeRelayDataFrame,
  createRpcRequest,
  decodeMessage,
  encodeMessage,
} from '@dsh-remote/protocol'
import { HostConnector } from '../src/connector.js'

const RELAY = process.env.RELAY_URL ?? 'https://dsh.g41.moe'
const ACCOUNT = process.env.RELAY_ACCOUNT
const PASSWORD = process.env.RELAY_PASSWORD
const DEVICE_ID = process.env.DEVICE_ID ?? '01JGXQ0000000000000000PROBE'
const IS_HOST = process.env.HOST === '1'
const CLIENT_ID = '01JGXQ0000000000000000CLNT'

const log = (message, detail) => console.log(`[${IS_HOST ? 'host' : 'client'}] ${message}`, detail ?? '')

const wsUrl = (() => {
  const u = new URL(RELAY)
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:'
  u.pathname = '/'
  return u.href
})()

async function authenticate(deviceId, role) {
  const pair = generateKeyPair()
  // **已是 base64url 字符串，不要再编码一次**（见 probe-connect 的说明）
  const identity = { privateKey: pair.privateKey, publicKey: pair.publicKey }
  const login = await (await fetch(`${RELAY}/api/webauthn/login/session`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: ACCOUNT, password: PASSWORD }),
  })).json()
  const reg = await (await fetch(`${RELAY}/api/webauthn/devices`, {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${login.token}` },
    body: JSON.stringify({
      v: 1,
      device: { deviceId, name: role, role, platform: 'linux', identityKey: identity.publicKey },
    }),
  })).json()
  return { identity, accessToken: reg.accessToken, accountToken: login.token }
}

/** 打开一条 WS 并发 hello。 */
async function open(deviceId, role) {
  const { identity, accessToken, accountToken } = await authenticate(deviceId, role)
  const socket = new WebSocket(wsUrl)
  const frames = []
  let notify = () => {}
  socket.on('message', (data) => {
    const frame = decodeRelayDataFrame(data.toString())
    frames.push(frame)
    notify()
  })
  const next = (match, timeout = 8000) => new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error(`等 ${match} 超时`)), timeout)
    const check = () => {
      const index = frames.findIndex(match)
      if (index < 0) return
      const [found] = frames.splice(index, 1)
      clearTimeout(deadline)
      resolve(found)
    }
    notify = check
    check()
  })

  await new Promise((resolve, reject) => {
    socket.on('open', resolve)
    socket.on('error', reject)
  })
  socket.send(encodeRelayDataFrame(createControlFrame('hello', {
    accessToken, deviceId, role, protocols: [1], capabilities: [],
  })))
  await next((f) => f.type === 'hello.ack')
  log('hello.ack')
  return { socket, identity, next, accountToken }
}

async function runHost() {
  // host 复用连接器 —— 它已经覆盖了 connect.incoming 与握手。
  const { identity, accessToken } = await authenticate(DEVICE_ID, 'host')
  const connector = new HostConnector({ relayUrl: RELAY, deviceId: DEVICE_ID, accessToken, identity, log })
  await connector.connect()
  log('等待 client…')
  // 保持进程活着，让 client 连进来
  await new Promise(() => {})
}

async function runClient() {
  const { socket, identity, next, accountToken } = await open(CLIENT_ID, 'client')
  const connectionId = crypto.randomUUID()
  socket.send(encodeRelayDataFrame(createControlFrame('connect.request', {
    hostDeviceId: DEVICE_ID,
    preferredTransports: ['relay'],
    capabilities: [],
  })))
  // **client 等的是 connect.accepted，不是 connect.incoming**
  // （2026-11-29 修）：incoming 是发给 **host** 的 —— 它带着 clientIdentityKey
  // 与 preferredTransports，client 本来就知道这些，所以不需要它。
  // 我第一版在这里等 incoming，于是永远超时，看起来像中继没转发。
  // **先查 host 的身份公钥**（2026-11-29 修）。
  //
  // 控制帧里**没有** hostIdentityKey —— `connect.accepted` 的 schema 里就没有
  // 这个字段。client 拿公钥的唯一途径是设备查询，而那个端点正是
  // 「寻址 + 在线」的用途：**我们从 passkey 里知道要连谁，才知道问哪一台。**
  const deviceRes = await fetch(`${RELAY}/api/webauthn/devices/${DEVICE_ID}`, {
    headers: { authorization: `Bearer ${accountToken}` },
  })
  if (!deviceRes.ok) {
    throw new Error(`查不到 host（${deviceRes.status}）—— hostId 对吗？`)
  }
  const hostDevice = await deviceRes.json()
  if (hostDevice.online !== true) {
    // **在线与否要分开报**：离线不是错误，是这个时刻不行。
    throw new Error('host 存在但离线 —— 先把 host 那边跑起来')
  }
  log('已确认 host 在线', { identityKey: String(hostDevice.identityKey).slice(0, 8) })

  const accepted = await next((f) => f.type === 'connect.accepted' || f.type === 'connect.rejected')
  if (accepted.type === 'connect.rejected') {
    throw new Error(`host 拒绝了：${accepted.payload?.code}`)
  }
  const cid = accepted.payload.connectionId
  log('host 已接受', { connectionId: cid.slice(0, 8) })

  // 发起 Noise
  const noise = new NoiseIkSession({
    role: 'initiator',
    localPrivateKey: identity.privateKey,
    localPublicKey: identity.publicKey,
    // host 的身份公钥来自 connect.accepted（client 那份没有它，所以要单独取）。
    remotePublicKey: hostDevice.identityKey,
    prologue: createNoisePrologue(cid, DEVICE_ID, CLIENT_ID),
  })
  const step1 = noise.writeHandshake()
  socket.send(encodeRelayDataFrame(createControlFrame('secure.handshake', {
    connectionId: cid, targetDeviceId: DEVICE_ID, step: 1, data: toBase64Url(step1),
  })))
  const step2 = await next((f) => f.type === 'secure.handshake' && f.payload.step === 2)
  noise.readHandshake(fromBase64Url(step2.payload.data))
  log('✔ Noise 握手完成')

  // 问一条 RPC
  const request = createRpcRequest('harness.transport.describe', {})
  socket.send(encodeRelayDataFrame(createControlFrame('relay', {
    connectionId: cid,
    targetDeviceId: DEVICE_ID,
    counter: 1,
    ciphertext: toBase64Url(noise.encrypt(encodeMessage(request))),
  })))

  const reply = await next((f) => f.type === 'relay')
  // **decodeMessage 返回一条消息，不是数组**（同一处错误在 host 侧也犯过）
  const message = decodeMessage(noise.decrypt(fromBase64Url(reply.payload.ciphertext)))
  log('✔ RPC 回复', JSON.stringify(message).slice(0, 240))
  socket.close()
  process.exit(0)
}

if (!ACCOUNT || !PASSWORD) {
  console.error('需要 RELAY_ACCOUNT 与 RELAY_PASSWORD')
  process.exit(2)
}
;(IS_HOST ? runHost() : runClient()).catch((error) => {
  console.error('失败:', error?.message ?? error)
  process.exit(1)
})
