/**
 * 绑定会话 —— host 端发起一次绑定时，那张「一次性凭据」的生命周期。
 *
 * ## 它解决什么
 *
 * 绑定的动作发生在**两个不同的源**上：
 *
 *     host 管理页   http://localhost:8625/admin      ← 发起
 *     server 绑定页 https://dsh.g41.moe/passkey/bind ← 执行
 *
 * 中间隔着一次 302 跳转，而跳转的参数是**用户可改的**。
 * 所以「这次结果属于我发起的那次请求」必须由**一个我们发的、猜不出来的、
 * 只能用一次的 id** 来绑定。
 *
 * ## 两条状态，不可混用
 *
 *     frozen    还没授权（首次绑定时一直在这个状态）
 *     ready     已通过「旧凭据授权」，可以去 WebAuthn
 *
 * **`frozen` 的会话不能拿去完成绑定。** 这是「发起者 = 执行者」那条规则的落点：
 * 光有一个 pendingId 只证明「我发起过」，不证明「做这件事的人是我」。
 *
 * ## 为什么它必须有 TTL
 *
 * 没有 TTL 的话，一条没人用的 pendingId 会永久留在内存里，
 * 而它**一旦被猜到就等于一张门票**。5 分钟是「够用户碰一下钥匙，
 * 又短到来不及被爆破」的折中。
 */

/** 一次绑定会话活多久。 */
export const BINDING_TTL_MS = 5 * 60 * 1000

export class BindingSessions {
  constructor({ ttlMs = BINDING_TTL_MS, now = () => Date.now() } = {}) {
    this.ttlMs = ttlMs
    this.now = now
    /** id → { id, createdAt, expiresAt, state, hostId, returnUrl, label } */
    this.sessions = new Map()
  }

  /**
   * 发起一次绑定。**返回的 id 只能用于这一次**。
   *
   * @param {object} options
   * @param {string} options.hostId
   * @param {string} options.returnUrl 回调地址 —— **调用方必须已校验过白名单**
   * @param {string} [options.label] 给用户看的设备名（比如「手机」）
   * @param {boolean} [options.requiresAuthorization] 是否还需要旧凭据授权
   */
  create({ hostId, returnUrl, label, challenge, requiresAuthorization = true, server }) {
    const id = crypto.randomUUID()
    const now = this.now()
    const session = {
      id,
      hostId,
      returnUrl,
      label,
      // **challenge 由 PasskeyService 生成、host 自己存**。
      // 中继永远看不到它 —— 它只出现在 redirectUrl 的 fragment 里。
      challenge,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      // **首次绑定没有旧凭据可授权**，所以由调用方决定初始状态。
      state: requiresAuthorization ? 'frozen' : 'ready',
      // ## **这次绑定用的中继地址**（2026-12-06）
      //
      // 完工时要写进凭据，成为「这把钥匙连哪台」。
      //
      // 而这里曾经漏过一步：`create()` 的参数列表里没有 `server`，
      // **解构时不存在的字段直接被丢掉** —— 调用方传了也等于没传。
      // 症状是「(未记录中继)」，而两边代码看起来都对。
      server,
    }
    this.sessions.set(id, session)
    this.#sweep()
    return session
  }

  #sweep() {
    const now = this.now()
    for (const [id, session] of this.sessions) {
      if (session.expiresAt <= now) this.sessions.delete(id)
    }
  }

  /**
   * 凭 id 取会话。**取不等于消费** —— 回调可能重试，而
   * 「已经完成过一次」与「还没开始」要能区分。
   */
  get(id) {
    const session = this.sessions.get(id)
    if (session === undefined) return undefined
    if (session.expiresAt <= this.now()) {
      this.sessions.delete(id)
      return undefined
    }
    return session
  }

  /**
   * 旧凭据授权通过。**只有 frozen → ready 这一条迁移**，
   * 已经 ready 的再授权一次不报错也不改变什么（幂等）。
   */
  authorize(id) {
    const session = this.get(id)
    if (session === undefined) return { ok: false, reason: 'unknown_or_expired' }
    if (session.state === 'ready') return { ok: true, session }
    session.state = 'ready'
    return { ok: true, session }
  }

  /**
   * 消费会话 —— 绑定完成时调用。**用完即删**：
   * 留着的话，同一条 pendingId 能再走一遍，而它对应的公钥已经存过了。
   */
  consume(id) {
    const session = this.get(id)
    if (session === undefined) return { ok: false, reason: 'unknown_or_expired' }
    if (session.state !== 'ready') {
      // **这是「发起者 = 执行者」的最后一道闸。**
      // 没经过授权就想完成的，一律拒，且**不告诉对方差在哪一步**。
      return { ok: false, reason: 'not_authorized' }
    }
    this.sessions.delete(id)
    return { ok: true, session }
  }

  get size() {
    this.#sweep()
    return this.sessions.size
  }
}
