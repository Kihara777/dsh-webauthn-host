/**
 * 账户令牌（account token）与「它来自哪把钥匙」的关联。
 *
 * ## 为什么需要这一层
 *
 * 我们要回答的问题是：**这条 WS 连接用的是哪把 passkey？**
 * 而 `hello` 帧里**没有** `credentialId` —— 那是上游定义的 shape，
 * 多塞一个字段会被 `.strip()` 静默删掉（实测过，和昨天那三次同一个机制）。
 *
 * 但有一条现成的路，一步都不用改协议：
 *
 *     passkey 登录 → 拿到 account token
 *         ↓
 *     host 在**发 token 的那一刻**就知道它验证的是哪把钥匙
 *         ↓
 *     把 credentialId 记在 token 上
 *         ↓
 *     之后凭 accessToken 查设备记录时，credentialId 一起出来
 *
 * **`accessToken` 本来就是「我是谁」的载体，我们只是让它多带一件事。**
 *
 * ## 为什么它是内存态
 *
 * 「哪条连接在用哪把钥匙」是**进程内的事实**。进程没了就没有「正在使用」。
 * 而 account token 本身的有效期是它自己的事，与这里无关。
 */

export class AccountTokens {
  /** @param {object} [options] @param {() => number} [options.now] */
  constructor({ now = () => Date.now() } = {}) {
    this.now = now
    /** token → { account, expiresAt, credentialId? } */
    this.tokens = new Map()
  }

  /**
   * 发一个 token。
   *
   * @param {object} options
   * @param {string} options.account
   * @param {number} options.expiresAt
   * @param {string} [options.credentialId] **来自 passkey 验证的凭据 id**
   */
  issue({ account, expiresAt, credentialId }) {
    const token = crypto.randomUUID().replace(/-/g, '') + crypto.randomUUID().replace(/-/g, '')
    this.tokens.set(token, {
      account,
      expiresAt,
      // **密码登录没有 credentialId** —— 那种 token 不能用来做「哪把钥匙在看」
      // 这类判断，而它也不该有。
      ...(credentialId === undefined ? {} : { credentialId }),
    })
    this.#sweep()
    return token
  }

  get(token) {
    const record = this.tokens.get(token)
    if (record === undefined) return undefined
    if (record.expiresAt <= this.now()) {
      this.tokens.delete(token)
      return undefined
    }
    return record
  }

  #sweep() {
    const now = this.now()
    for (const [token, record] of this.tokens) {
      if (record.expiresAt <= now) this.tokens.delete(token)
    }
  }

  get size() {
    this.#sweep()
    return this.tokens.size
  }
}

/**
 * 「哪条连接正在用哪把钥匙」的运行态。
 *
 * 它支撑两件事：
 *   · 管理界面把**正在使用**的那条置顶并变灰只读
 *   · 「断开」能只踢掉某一把钥匙对应的连接
 *
 * **不落盘**：进程没了，就没有「正在使用」这回事。
 */
export class ActiveCredentials {
  constructor() {
    /** credentialId → { deviceId, since, connections: Set<socket> } */
    this.entries = new Map()
  }

  /**
   * 一条连接上线。
   *
   * **一把钥匙可能有多条连接**（同一台设备重连、或客户端开了两条），
   * 所以这里用 Set 而不是单值 —— 只记最后一条的话，
   * 「断开」会漏掉仍在跑的那些。
   */
  attach(credentialId, deviceId, socket) {
    if (credentialId === undefined) return
    const entry = this.entries.get(credentialId) ?? {
      deviceId,
      since: Date.now(),
      connections: new Set(),
    }
    entry.connections.add(socket)
    this.entries.set(credentialId, entry)
  }

  detach(credentialId, socket) {
    if (credentialId === undefined) return
    const entry = this.entries.get(credentialId)
    if (entry === undefined) return
    entry.connections.delete(socket)
    // **最后一条走了才删** —— 否则「重连的瞬间」会被误判成「没人用」。
    if (entry.connections.size === 0) this.entries.delete(credentialId)
  }

  /** 这把钥匙现在有没有在被用。 */
  isActive(credentialId) {
    return this.entries.has(credentialId)
  }

  /** 管理界面要的那份排序结果：正在用的在前。 */
  order(credentialIds) {
    return [...credentialIds].sort((a, b) => {
      const aActive = this.isActive(a) ? 0 : 1
      const bActive = this.isActive(b) ? 0 : 1
      return aActive - bActive
    })
  }

  /** 断开：把这个 credentialId 的所有连接踢掉，返回踢了几条。 */
  disconnect(credentialId) {
    const entry = this.entries.get(credentialId)
    if (entry === undefined) return 0
    let closed = 0
    for (const socket of entry.connections) {
      try {
        // **4004 是我们自己的码**：与上游的 4001-4003 不冲突，
        // 而客户端能据此区分「被管理端断开」与「网络问题」。
        socket.close(4004, 'DISCONNECTED_BY_HOST')
        closed += 1
      } catch {
        // 已经关掉的连接不该让整个断开操作失败。
      }
    }
    this.entries.delete(credentialId)
    return closed
  }

  get activeIds() {
    return [...this.entries.keys()]
  }
}
