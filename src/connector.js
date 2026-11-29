/**
 * 最小 host 侧连接器 —— 先让「连上、握手、通一条 RPC」这条线成立。
 *
 * ## 它做到哪一步
 *
 *     ① 用 passkey 登录中继拿 account token
 *     ② 连 WS，发 hello，收 hello.ack
 *     ③ 等 client 的 connect.request → 我们 connect.accepted
 *     ④ 收到 secure.handshake step 1 → Noise IK responder → 回 step 2
 *     ⑤ 之后 relay 帧走密文，RPC 从里面解出来
 *
 * **第 ⑤ 步之后只实现 `harness.transport.describe` 一条 RPC** ——
 * 那是客户端建立会话时最先问的东西。足够验证整条链路，不必先实现全部方法。
 *
 * ## 为什么先做这一条
 *
 * dsh-go 连上之后**第一件事**就是问 capability 表。如果它返回不对，
 * 客户端会立刻放弃，而后面的（会话列表、聊天）根本走不到。
 * **先把这一段打通，就等于证明了链路成立。**
 *
 * ## 哪部分不是我们写的
 *
 * Noise、DSHF 分片、帧编解码全部来自上游 `@dsh-remote/{crypto,protocol}`
 * （已 vendor）。**我们只负责编排** —— 自己实现密码学是这一行里最不该做的事。
 */
import WebSocket from 'ws'
import {
  NoiseIkSession,
  createNoisePrologue,
  fromBase64Url,
  toBase64Url,
} from '../vendor/crypto/dist/index.js'
import {
  createControlFrame,
  encodeRelayDataFrame,
  decodeRelayDataFrame,
  createRpcResponse,
  createRpcError,
  decodeMessage,
  encodeMessage,
} from '@dsh-remote/protocol'

/** 客户端连上后会问的能力表。**返回空表等于「我只支持最基础的东西」。** */
const MINIMAL_CAPABILITIES = ['harness.remote.v1']

export class HostConnector {
  /**
   * @param {object} options
   * @param {string} options.relayUrl      中继地址（https://… 或 wss://…）
   * @param {string} options.deviceId      本机 deviceId
   * @param {string} options.accessToken   通过 passkey 登录换来的 token
   * @param {{ publicKey: string, privateKey: string }} options.identity
   *   身份密钥对（base64url）。**身份是这套协议的根**：Noise 用它认人。
   * @param {string} options.identityKey   identity.publicKey 的同义（协议里叫 identityKey）
   * @param {(message: string, detail?: unknown) => void} [options.log]
   */
  constructor({ relayUrl, deviceId, accessToken, identity, identityKey, log = () => {} }) {
    this.relayUrl = relayUrl
    this.deviceId = deviceId
    this.accessToken = accessToken
    this.identity = identity
    this.identityKey = identityKey ?? identity.publicKey
    this.log = log
    /** connectionId → { noise, peerDeviceId } */
    this.tunnels = new Map()
    this.socket = undefined
    /** relay 计数器由中继校验单调性，每帧递增。 */
    this.counter = 0
  }

  /** 把 https:// 换成 wss:// —— 中继的 WS 与 REST 同源同端口。 */
  #wsUrl() {
    const url = new URL(this.relayUrl)
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
    url.pathname = '/'
    return url.href
  }

  connect() {
    return new Promise((resolve, reject) => {
      const socket = new WebSocket(this.#wsUrl())
      this.socket = socket
      let settled = false

      socket.on('open', () => {
        socket.send(encodeRelayDataFrame(createControlFrame('hello', {
          accessToken: this.accessToken,
          deviceId: this.deviceId,
          role: 'host',
          protocols: [1],
          capabilities: [],
        })))
      })

      socket.on('message', (data) => {
        let frame
        try {
          frame = decodeRelayDataFrame(data.toString())
        } catch (error) {
          // **解析不了就记下来，不要静默丢掉** —— 一帧解析失败通常意味着
          // 对端与我们的协议代不同，而那是最难查的一类。
          this.log('无法解析的帧', { error: String(error).slice(0, 120) })
          return
        }
        this.#onFrame(frame)
        if (!settled && frame.type === 'hello.ack') {
          settled = true
          resolve({ session: this })
        }
        if (frame.type === 'error' && !settled) {
          settled = true
          reject(new Error(`中继拒绝: ${frame.payload?.code ?? 'UNKNOWN'}`))
        }
      })

      socket.on('error', (error) => {
        if (!settled) { settled = true; reject(error) }
        else this.log('连接错误', { message: String(error).slice(0, 120) })
      })

      socket.on('close', () => {
        this.log('与中继断开')
        for (const tunnel of this.tunnels.values()) tunnel.noise.destroy?.()
        this.tunnels.clear()
      })
    })
  }

  #send(type, payload) {
    if (this.socket?.readyState !== WebSocket.OPEN) return
    this.socket.send(encodeRelayDataFrame(createControlFrame(type, payload)))
  }

  #onFrame(frame) {
    switch (frame.type) {
      case 'hello.ack':
        this.log('已连上中继', { serverVersion: frame.payload?.serverVersion })
        return
      case 'ping':
        this.#send('pong', { nonce: frame.payload?.nonce })
        return
      case 'connect.request':
        // 中继把 client 的请求转发给我们（它先发 connect.incoming，
        // 我们在这里直接接受 —— 最小路径，不做人工审批）。
        this.log('有人要连进来', { connectionId: frame.payload?.connectionId })
        return
      case 'connect.incoming':
        this.#acceptIncoming(frame.payload)
        return
      case 'secure.handshake':
        this.#onHandshake(frame.payload)
        return
      case 'relay':
        this.#onRelay(frame.payload)
        return
      default:
        // 其余帧（signal.*、transport.selected、lease.*）最小路径不需要。
        return
    }
  }

  #acceptIncoming(payload) {
    const connectionId = payload?.connectionId
    if (typeof connectionId !== 'string') return
    const peerDeviceId = payload?.clientDeviceId ?? payload?.fromDeviceId
    const peerPublicKey = payload?.clientIdentityKey
    if (typeof peerDeviceId !== 'string' || typeof peerPublicKey !== 'string') {
      this.log('connect.incoming 缺字段', { peerDeviceId, hasKey: typeof peerPublicKey })
      return
    }

    const noise = new NoiseIkSession({
      // **host 是 responder** —— client 发起，我们应答。
      role: 'responder',
      localPrivateKey: this.identity.privateKey,
      localPublicKey: this.identity.publicKey,
      remotePublicKey: peerPublicKey,
      // 会话绑定：同一个 connectionId 上的握手才有意义。
      // **参数顺序是 (connectionId, host, client)** —— 我一开始传反了，
      // 而症状是握手在中段开始不一致。金标准向量才查得出来。
      prologue: createNoisePrologue(connectionId, this.deviceId, peerDeviceId),
    })
    this.tunnels.set(connectionId, { noise, peerDeviceId })
    // 先告诉中继「我接受了」，握手随后开始 —— 顺序与上游一致。
    this.#send('connect.accepted', { connectionId, capabilities: [] })
  }

  #onHandshake(payload) {
    const connectionId = payload?.connectionId
    const tunnel = this.tunnels.get(connectionId)
    if (tunnel === undefined || payload?.targetDeviceId !== this.deviceId || payload.step !== 1) {
      this.log('握手帧与连接对不上', { connectionId, step: payload?.step })
      return
    }
    try {
      // **三行就是全部** —— Noise 的实现全在上游那个包里。
      tunnel.noise.readHandshake(fromBase64Url(payload.data))
      const reply = tunnel.noise.writeHandshake()
      if (!tunnel.noise.complete) throw new Error('Noise IK 握手未完成')
      this.#send('secure.handshake', {
        connectionId,
        targetDeviceId: tunnel.peerDeviceId,
        step: 2,
        data: toBase64Url(reply),
      })
      this.log('安全通道已建立', { connectionId: connectionId.slice(0, 8) })
    } catch (error) {
      // **失败要说出来**：握手失败通常是身份密钥对不上，
      // 而那种错误在两端都只表现为「连不上」。
      this.log('握手失败', { connectionId, error: String(error).slice(0, 160) })
      this.tunnels.delete(connectionId)
    }
  }

  #onRelay(payload) {
    const connectionId = payload?.connectionId
    const tunnel = this.tunnels.get(connectionId)
    if (tunnel === undefined || tunnel.noise.complete !== true) return
    let plaintext
    try {
      plaintext = tunnel.noise.decrypt(fromBase64Url(payload.ciphertext))
    } catch {
      this.log('解不开的密文帧', { connectionId })
      return
    }
    // **`decodeMessage` 返回一条消息，不是数组**（2026-11-29 修）。
    // 我按「一个 relay 帧可能装多条」写的循环，而协议里一帧就是一条。
    let message
    try {
      message = decodeMessage(plaintext)
    } catch (error) {
      this.log('解不出的明文', { error: String(error).slice(0, 120) })
      return
    }
    void this.#onMessage(tunnel, connectionId, message)
  }

  async #onMessage(tunnel, connectionId, message) {
    if (message.type === 'rpc.request') {
      const result = await this.#handleRpc(message)
      this.#sendEncrypted(tunnel, connectionId, result)
      return
    }
    // 最小路径只处理 RPC；event / rpc.response 是从我们发出去的，不该回来。
  }

  async #handleRpc(request) {
    // **method 在 payload 里，不在顶层**（2026-11-29 修）。
    // `createMessage('rpc.request', { method, params })` —— 而 `id` 才是顶层的。
    const requestId = request.id
    const { method, params } = request.payload ?? {}
    try {
      if (method === 'harness.transport.describe') {
        // **客户端连上后问的第一件事**。返回能力表，它据此决定能做什么。
        return createRpcResponse(requestId, { capabilities: MINIMAL_CAPABILITIES })
      }
      // 其余方法：**明确说「不支持」，不要假装成功**。
      // 假装成功会让客户端在后续调用上莫名其妙地失败。
      return createRpcError(requestId, 'METHOD_NOT_FOUND', `不支持的方法：${String(method)}`)
    } catch (error) {
      return createRpcError(requestId, 'INTERNAL', String(error).slice(0, 200))
    }
  }

  #sendEncrypted(tunnel, connectionId, message) {
    if (this.socket?.readyState !== WebSocket.OPEN) return
    const ciphertext = tunnel.noise.encrypt(encodeMessage(message))
    this.#send('relay', {
      connectionId,
      targetDeviceId: tunnel.peerDeviceId,
      counter: ++this.counter,
      ciphertext: toBase64Url(ciphertext),
    })
  }
}
