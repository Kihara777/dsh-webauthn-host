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
import { isAllowedReturnUrl } from './bind-api.js'

export class AdminApi {
  /**
   * @param {object} options
   * @param {import('./host-credentials.js').HostCredentialStore} options.credentials
   * @param {import('./account-tokens.js').ActiveCredentials} options.activeCredentials
   * @param {import('./bind-api.js').BindApi} [options.bindApi]
   */
  constructor({ credentials, activeCredentials, bindApi, hostId }) {
    this.credentials = credentials
    this.activeCredentials = activeCredentials
    this.bindApi = bindApi
    this.hostId = hostId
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

  /** 绑定入口 —— 把 returnUrl 白名单校验交给 BindApi。 */
  async startBinding({ returnUrl, label, serverUrl }) {
    if (this.bindApi === undefined) return { ok: false, code: 'BINDING_DISABLED' }
    return this.bindApi.begin({ returnUrl, label, serverUrl })
  }
}

export { isAllowedReturnUrl }
