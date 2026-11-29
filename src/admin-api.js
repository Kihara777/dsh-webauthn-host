/**
 * 管理 API —— host 端那面板背后的四个动作。
 *
 * ## 它凭什么在 host 而不在 server
 *
 * 中继是公网入口。**它上面任何管理界面都是扩大了的攻击面。**
 * 而 host 在本地、只有主人能碰 —— 管理动作放那里，权限天然收敛。
 *
 * ## 每条动作的状态从哪来
 *
 *     credentials        已绑定（持久化，见 host-credentials.js）
 *     activeCredentials  正在使用（内存，见 account-tokens.js）
 *     sessions           待完成的绑定（内存，见 binding-sessions.js）
 *
 * 三者合一才知道「这个按钮现在该不该能点」。
 *
 * ## 规则（DESIGN.md 第四、五版）
 *
 *     当前会话的凭据   置顶
 *     每行只有一个动作：当前 = 断开，其余 = 作废
 *     转发模式下，**非当前设备的作废变灰**
 *     作废在「正在使用时」也变灰 —— 要先断开
 */
import crypto from 'node:crypto'
import { isAllowedReturnUrl } from './bind-api.js'

export class AdminApi {
  /**
   * @param {object} options
   * @param {import('./host-credentials.js').HostCredentialStore} options.credentials
   * @param {import('./account-tokens.js').ActiveCredentials} options.activeCredentials
   * @param {import('./bind-api.js').BindApi} [options.bindApi]
   */
  constructor({ credentials, activeCredentials, bindApi, hostId, fetchImpl }) {
    // 探测用。**注入是为了测试里不打真网络。**
    this.fetchImpl = fetchImpl ?? globalThis.fetch
    this.credentials = credentials
    this.activeCredentials = activeCredentials
    this.bindApi = bindApi
    this.hostId = hostId
    /**
     * 「连接中继」的临时会话：pendingId → { returnUrl, challenge, server }。
     *
     * **内存，TTL 5 分钟** —— 它只该活到用户碰完钥匙。
     * 与绑定那条路用的是同一个形状（BindingSessions），只是不需要
     * 「待激活」那一套（这里不产出凭据）。
     */
    this.connectSessions = new Map()
    this.connectSessionTtlMs = 5 * 60 * 1000
    this.connectSessionsApi = {
      create: ({ returnUrl, challenge, server }) => {
        const pendingId = crypto.randomBytes(16).toString('base64url')
        this.connectSessions.set(pendingId, { returnUrl, challenge, server, expiresAt: Date.now() + this.connectSessionTtlMs })
        // 顺手清过期 —— 这个表只会有一两条，清起来是常数代价。
        for (const [id, v] of this.connectSessions) {
          if (v.expiresAt <= Date.now()) this.connectSessions.delete(id)
        }
        return pendingId
      },
      consume: (pendingId) => {
        const entry = this.connectSessions.get(pendingId)
        if (entry === undefined) return undefined
        this.connectSessions.delete(pendingId)
        if (entry.expiresAt <= Date.now()) return undefined
        return entry
      },
    }
  }

  /**
   * 列出设备。
   *
   * **每条都带 `can` 字段** —— 界面据此决定按钮的样子，
   * 而**服务端自己也要按同一份判断拒绝**（见 `revoke` / `disconnect`）。
   * 只做前者是「假装的锁」。
   */
  list() {
    const items = this.credentials.list()
    const byId = new Map(items.map((c) => [c.credentialId, c]))
    // **待激活的排最前，其次正在用的** —— 前者等着人处理，后者是当前焦点。
    // 打开面板的人十次有九次想处理这两类。
    const ordered = this.activeCredentials.order(items.map((c) => c.credentialId))
    ordered.sort((a, b) => {
      const aPending = byId.get(a)?.status !== 'active' ? 0 : 1
      const bPending = byId.get(b)?.status !== 'active' ? 0 : 1
      if (aPending !== bPending) return aPending - bPending
      return 0
    })
    return ordered.map((credentialId) => {
      const entry = byId.get(credentialId)
      const active = this.activeCredentials.isActive(credentialId)
      // **待激活优先于「在用」** —— 它还不能连，所以谈不上断开。
      const pending = entry.status !== 'active'
      return {
        credentialId,
        name: entry.name,
        userName: entry.userName,
        boundAt: entry.boundAt,
        status: entry.status,
        active,
        // **每行只有一个动作**：待激活 = 启用，正在用 = 断开，其余 = 作废。
        action: pending ? 'activate' : (active ? 'disconnect' : 'revoke'),
      }
    })
  }

  /**
   * 作废一台设备。
   *
   * **正在使用时拒绝** —— 不能在一个人正坐着时把椅子抽走。
   * 而「想换椅子」的人该用 `disconnect`，那是另一个动作。
   */
  revoke(credentialId) {
    const entry = this.credentials.get(credentialId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    if (this.activeCredentials.isActive(credentialId)) {
      return {
        ok: false,
        code: 'IN_USE',
        // **告诉用户下一步该做什么**，而不是只说「不行」。
        hint: '这台设备正在连接中。请先断开，再作废。',
      }
    }
    const result = this.credentials.revoke(credentialId)
    if (!result) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    return { ok: true, ...result }
  }

  /**
   * 断开一台设备。
   *
   * **这正是「在用时」唯一允许的动作** —— 它是「换椅子」而不是「抽椅子」。
   * 与作废的区别也在这里：**凭据保留**，下次还能连。
   */
  disconnect(credentialId) {
    const entry = this.credentials.get(credentialId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    if (!this.activeCredentials.isActive(credentialId)) {
      return { ok: false, code: 'NOT_CONNECTED', hint: '这台设备当前没有连接。' }
    }
    const closed = this.activeCredentials.disconnect(credentialId)
    return { ok: true, closed }
  }

  /**
   * 改名。
   *
   * **正在使用时只读** —— 改名本身不危险，但它会让人以为「这条可以被编辑」，
   * 而同一个界面上的作废是不可逆的。**把可逆与不可逆的放在同一个状态里，
   * 用户迟早点错。**
   */
  rename(credentialId, name) {
    const entry = this.credentials.get(credentialId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    if (this.activeCredentials.isActive(credentialId)) {
      return { ok: false, code: 'IN_USE', hint: '这台设备正在连接中，暂时不能改名。' }
    }
    if (typeof name !== 'string' || name.trim() === '') {
      return { ok: false, code: 'INVALID_NAME' }
    }
    // 走 put 的「更新」语义：它保留 boundAt 与 ticketVersion。
    this.credentials.put({ ...entry, name: name.trim() })
    return { ok: true, name: name.trim() }
  }

  /**
   * 启用一条待激活的凭据。
   *
   * **这是绑定的最后一道闸**（2026-11-28）。前两层防护挡住绝大多数冒名绑定，
   * 但挡不住「有人在正确时间点抢先完成」—— 而这一步挡得住，
   * 因为它要求有人在**这台机器上**点一下。
   */
  activate(credentialId) {
    const entry = this.credentials.get(credentialId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    const result = this.credentials.activate(credentialId)
    if (!result.ok) return result
    return { ok: true, credentialId, status: 'active' }
  }

  /** 当前记住的中继（可能是 null —— 那表示还没设过）。 */
  currentServer() {
    return this.credentials.getServer()
  }

  /**
   * 探测一个地址是不是能用的中继。
   *
   * **现在只验「服务在不在」**（2026-11-28 她定的）：
   * 打它的 `/health`，200 就算过。以后可以加更多判据
   * （版本、能力表），但那要先有「中继该长什么样」的约定。
   *
   * 返回里带 `ok` 与**探测到的实际地址** —— 用户填 `dsh.g41.moe`
   * 没写协议时，我们替他补成 https 再存。
   */
  async probeServer(raw) {
    const normalized = normalizeServerUrl(raw)
    if (normalized === undefined) return { ok: false, code: 'INVALID_URL' }
    let response
    try {
      response = await this.fetchImpl(normalized + '/health', {
        method: 'GET',
        // **超时要短**：面板上点一下等十秒会让人以为坏了。
        signal: AbortSignal.timeout(5000),
      })
    } catch {
      return { ok: false, code: 'UNREACHABLE', server: normalized }
    }
    if (!response.ok) return { ok: false, code: 'NOT_A_DSH_SERVER', server: normalized, status: response.status }
    return { ok: true, server: normalized }
  }

  /** 保存探测通过的中继地址。**只接受探测通过过的**，见 handler。 */
  /**
   * 用账号 token 问中继「这台机器是谁」。
   *
   * 中继那边会拿 token 里的 credentialId 去查 userHandle ——
   * 也就是**用哪把钥匙登录的，就登记哪台机器**。
   */
  async relayRegisterGrant({ relayToken }) {
    // **中继地址来自凭据库**（用户在面板上填的那份）。
    const server = this.credentials.getServer()?.origin
    if (server === undefined) return { ok: false, code: 'SERVER_NOT_SET' }
    if (typeof relayToken !== 'string' || relayToken === '') {
      return { ok: false, code: 'INVALID_MESSAGE' }
    }
    try {
      const res = await fetch(server.replace(/\/$/, '') + '/api/v1/devices/register-grant', {
        method: 'POST',
        headers: { authorization: `Bearer ${relayToken}` },
      })
      const text = await res.text()
      if (!res.ok) {
        // **把中继的错误码带回去**：403 是「密码登录说不清哪台机器」，
        // 404 是「这把钥匙没有对应的 host」，两种处置不同。
        let code = 'RELAY_REJECTED'
        try { code = JSON.parse(text).error.code ?? code } catch { /* 不是 JSON 就用默认 */ }
        return { ok: false, code, status: res.status }
      }
      return { ok: true, ...JSON.parse(text) }
    } catch (error) {
      return { ok: false, code: 'RELAY_UNREACHABLE', detail: String(error).slice(0, 160) }
    }
  }

  /**
   * 登记这台机器，拿设备 token。
   *
   * **identityKey 由 host 自己出** —— 中继不该替它决定这台机器的密码学身份。
   */
  async relayRegister({ relayToken, hostId, identityKey }) {
    const server = this.credentials.getServer()?.origin
    if (server === undefined) return { ok: false, code: 'SERVER_NOT_SET' }
    try {
      const res = await fetch(server.replace(/\/$/, '') + '/api/v1/devices/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${relayToken}` },
        body: JSON.stringify({
          v: 1,
          device: {
            deviceId: hostId || this.hostId,
            name: this.hostName ?? hostId ?? this.hostId,
            role: 'host',
            platform: process.platform,
            identityKey,
          },
        }),
      })
      const text = await res.text()
      if (!res.ok) {
        let code = 'RELAY_REJECTED'
        try { code = JSON.parse(text).error.code ?? code } catch { /* 默认 */ }
        return { ok: false, code, status: res.status }
      }
      const tokens = JSON.parse(text)
      // **设备 token 存进凭据库** —— dialer 从那里读，于是自动开始拨号。
      this.credentials.setDeviceToken(tokens.accessToken)
      return { ok: true }
    } catch (error) {
      return { ok: false, code: 'RELAY_UNREACHABLE', detail: String(error).slice(0, 160) }
    }
  }

  saveServer(server) {
    this.credentials.setServer({ origin: server })
    return { ok: true, server }
  }

  /** 绑定入口 —— 把 returnUrl 白名单校验交给 BindApi。 */
  async startBinding({ returnUrl, label, serverUrl, requestOrigin }) {
    // **没有记住的服务器就不许绑** —— 插件不替用户假定任何一台。
    const remembered = this.credentials.getServer()
    const target = serverUrl ?? remembered?.origin
    if (target === undefined) return { ok: false, code: 'SERVER_NOT_SET' }
    if (this.bindApi === undefined) return { ok: false, code: 'BINDING_DISABLED' }
    return this.bindApi.begin({ returnUrl, label, serverUrl: target, requestOrigin })
  }
}

export { isAllowedReturnUrl }

/**
 * 把用户填的地址规范化。
 *
 * **补协议是这里最要紧的一件事**：用户会填 `dsh.g41.moe`，
 * 而 `new URL('dsh.g41.moe')` 会抛，于是校验失败、提示「地址不合法」——
 * 而用户觉得自己填的就是对的。
 *
 * 明确要求 https（WebAuthn 要安全上下文），但**允许省略协议**。
 */
export function normalizeServerUrl(raw) {
  if (typeof raw !== 'string') return undefined
  const text = raw.trim()
  if (text === '') return undefined
  // 没写协议就补 https —— 那是我们唯一接受的那个。
  const withScheme = /^https?:/i.test(text) ? text : 'https://' + text
  let url
  try {
    url = new URL(withScheme)
  } catch {
    return undefined
  }
  // **http 一律拒**：绑定页要在安全上下文里跑 WebAuthn。
  if (url.protocol !== 'https:') return undefined
  if (url.username !== '' || url.password !== '') return undefined
  // 只留 origin：路径由我们决定（/passkey/bind）。
  return url.origin
}
