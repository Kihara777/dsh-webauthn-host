/**
 * host 端的凭据存储 —— **这套设计里唯一持久化的东西**。
 *
 * ## 存什么
 *
 *     每台已绑定的 client：
 *       credentialId   （base64url）
 *       publicKey      （base64url，COSE 公钥）
 *       counter        签名计数器（防克隆）
 *       name           用户给这台设备起的名字
 *       boundAt        绑定时间
 *       ticketVersion  该设备的票据版本号
 *
 * ## 为什么公钥必须在 host 本地
 *
 * 中继零存储是本设计的前提。而**验证 assertion 需要公钥** ——
 * 它只能来自 host 自己。没有别的来源：
 *
 *     中继存 → 违背零存储
 *     client 传 → 那任何人都能传一份假公钥
 *
 * 所以「绑定」这个动作**只能由 host 发起**：host 生成 challenge，
 * 浏览器在它面前完成注册，公钥直接落进这个文件。
 *
 * ## 票据版本号的用途
 *
 * 作废一台设备时**递增它的版本号**，而不是只删公钥。
 * 这样即使某个长期票据还活着，版本号对不上也会被拒 ——
 * 「删公钥」只能挡住新签名，挡不住已经发出去的票据。
 */
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import crypto from 'node:crypto'

const EMPTY = { version: 1, credentials: {}, server: null, deviceToken: null, hostId: null }

/**
 * ## 为什么设备 token 单独存
 *
 * 它证明「这台机器」的身份（拨号、申请隧道都用它），
 * 与「哪把钥匙能登录」是两件事 —— 后者在 `credentials` 里。
 *
 * 一份凭据被 revoke 之后，设备 token 仍然有效：那台机器还是那台机器，
 * 只是那把钥匙不能再登了。
 */

export class HostCredentialStore {
  /**
   * @param {string} path 本地文件路径（JSON）
   */
  constructor(path) {
    this.path = path
    this.data = this.#load()
  }

  #load() {
    try {
      const parsed = JSON.parse(readFileSync(this.path, 'utf8'))
      // **格式版本要检查**：以后改结构时，旧文件不能静默被当成新格式读。
      if (parsed?.version !== EMPTY.version) return structuredClone(EMPTY)
      return parsed
    } catch {
      // 文件不存在或损坏 —— 从空开始，**不抛**：
      // 第一次运行时文件本来就不存在，那不是错误。
      return structuredClone(EMPTY)
    }
  }

  /**
   * 原子写。**先写临时文件再 rename** —— 直接覆盖时若进程被杀，
   * 留下的半截 JSON 会让下次启动丢掉所有绑定。
   */
  #save() {
    mkdirSync(dirname(this.path), { recursive: true })
    const tmp = `${this.path}.tmp`
    writeFileSync(tmp, JSON.stringify(this.data, null, 2), { mode: 0o600 })
    renameSync(tmp, this.path)
  }

  /** 绑定时调用。**同一 credentialId 重复绑定不报错，而是覆盖** —— 那是「更新凭据」。 */
  put({ credentialId, publicKey, counter = 0, name, hostId, userName, status, transports, serverOrigin }) {
    const existing = this.data.credentials[credentialId]
    this.data.credentials[credentialId] = {
      credentialId,
      publicKey,
      counter,
      name: name ?? existing?.name ?? '未命名设备',
      hostId,
      // ## 每把钥匙记住它绑定的那台中继（2026-12-05 她定的）
      //
      // 中继地址不是「全局默认值」，而是**每把钥匙各自的属性** ——
      // 绑定时就定下来，之后不可改：
      //
      //     改地址就等于换身份，而那把钥匙里的凭据仍属于旧的那台
      //
      // 所以地址跟着凭据走。`null` 表示历史凭据（迁移期）。
      serverOrigin: serverOrigin ?? existing?.serverOrigin ?? null,
      boundAt: existing?.boundAt ?? Date.now(),
      // **新绑定一律是 pending**（2026-11-28 她定的第三层防护）。
      //
      // 它是恶意绑定的兜底：前两层（pendingId 藏在 fragment 里、challenge 对不上）
      // 挡不住「有人在正确的时间点抢先完成」—— 而这一步挡得住，因为
      // **启用是一个物理动作**，攻击者做不到。
      //
      // 更新已有凭据时保留原状态：重新注册一把已经在用的钥匙不该把它打回待激活。
      status: existing?.status ?? status ?? 'pending',
      // **transports 要存**（2026-11-28）：注册时验证器报回来的接口类型
      // （usb / nfc / internal …）。`excludeCredentials` 靠它决定用哪条接口
      // 去比对，而**不存就等于每次都给一个残缺的排除项**。
      transports: transports ?? existing?.transports ?? [],
      // **更新凭据时保留原版本号**：那台设备的旧票据该继续有效。
      ticketVersion: existing?.ticketVersion ?? 1,
      // **userName 要存**：作废时用它告诉用户去钥匙里删哪一条。
      userName: userName ?? existing?.userName,
    }
    this.#save()
    return this.data.credentials[credentialId]
  }

  /**
   * 启用一条待激活的凭据。
   *
   * **只有 pending → active 这一条迁移。** 已经 active 的再启用一次返回 ok
   * （幂等，界面重试不会报错）；不存在的返回 false。
   */
  activate(credentialId) {
    const entry = this.data.credentials[credentialId]
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    if (entry.status === 'active') return { ok: true, status: 'active' }
    entry.status = 'active'
    entry.activatedAt = Date.now()
    this.#save()
    return { ok: true, status: 'active' }
  }

  /**
   * 记住这台 host 用哪台中继（2026-11-28 她定的）。
   *
   * **没有默认值** —— 用哪台是用户的选择，不该由插件替他假定。
   * 存下来的地址会常驻在面板上，可随时改。
   */
  /**
   * 记下「最近一次验证通过的中继地址」。
   *
   * ## 它不再是「默认地址」（2026-12-05 她定的）
   *
   * 原来的语义是「用户设了哪台中继」—— 一份**全局默认值**。
   * 而中继地址其实是**每把钥匙各自的属性**（见 put 的 serverOrigin）。
   *
   * 现在这一格只剩一个用途：**下次添加钥匙时，预填上一次用过的地址**。
   * **它不参与任何绑定决策** —— 绑定用哪台，由调用方显式传入。
   */
  setLastVerifiedServer(server) {
    this.data.server = server === null ? null : { ...server, savedAt: Date.now() }
    this.#save()
    return this.data.server
  }

  /**
   * 这台机器在中继上的**身份标识**。
   *
   * ## 为什么不是主机名（2026-12-03 定）
   *
   * `userHandle = sha256(hostId)[0..16]` —— 也就是说 **hostId 就是身份**。
   *
   *     用主机名   → **改一次主机名，之前绑定的所有钥匙都对不上了**
   *     ← 而那是一次真实会发生的事（换机器名、重装、容器重建）
   *
   * 所以：**首次启动时随机生成一次，之后持久化**。用户看不见它，
   * 而它稳定。
   *
   * 给人看的名字是另一个字段（`displayName`），那是可以随时改的。
   */
  getHostId() {
    if (typeof this.data.hostId === 'string' && this.data.hostId !== '') return this.data.hostId
    // 首次：生成并落盘。**同一个值之后永远不变**。
    // **UUID**：随处可见的形态，别的系统认它，人也容易复制粘贴。
    const id = crypto.randomUUID()
    this.data.hostId = id
    this.#save()
    return id
  }

  /**
   * **换一个 hostId，并清空所有凭据**（2026-12-05 她定的功能）。
   *
   * ## 为什么两者必须一起
   *
   * `userHandle = sha256(hostId)[:16]` —— hostId 就是身份。
   * 换了身份而留着旧凭据，那些凭据指向的是**旧身份的中继登记**，
   * 会永远连不上、也不会自己消失。
   *
   * ## 调用方负责先销账
   *
   * 中继那边那条旧登记要先撤销（`DELETE /api/webauthn/devices/<id>`），
   * 而那是 `AdminApi.regenerateHostId` 的事 —— 这里只管本地。
   * **本地这一步不做网络请求**，所以它不会失败半途。
   */
  regenerateHostId() {
    const previous = this.data.hostId ?? null
    this.data.hostId = null
    this.data.credentials = {}
    this.data.deviceToken = null
    this.#save()
    const next = this.getHostId()
    return { previous, next, revokedCredentials: true }
  }

  /** 设备 token —— 拨号时用它申请隧道。 */
  getDeviceToken() {
    return this.data.deviceToken ?? undefined
  }

  setDeviceToken(token) {
    this.data.deviceToken = token ?? null
    this.#save()
    return this.data.deviceToken
  }

  getServer() {
    return this.data.server ?? null
  }

  /** 这把钥匙现在能不能用来连接。**待激活的不能用。** */
  isUsable(credentialId) {
    return this.data.credentials[credentialId]?.status === 'active'
  }

  get(credentialId) {
    return this.data.credentials[credentialId]
  }

  /**
   * 启用一条待激活的凭据。
   *
   * **只有 pending → active 这一条迁移。** 已经 active 的再启用一次返回 ok
   * （幂等，界面重试不会报错）；不存在的返回 false。
   */
  activate(credentialId) {
    const entry = this.data.credentials[credentialId]
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    if (entry.status === 'active') return { ok: true, status: 'active' }
    entry.status = 'active'
    entry.activatedAt = Date.now()
    this.#save()
    return { ok: true, status: 'active' }
  }

  /** 这把钥匙现在能不能用来连接。**待激活的不能用。** */
  isUsable(credentialId) {
    return this.data.credentials[credentialId]?.status === 'active'
  }

  list() {
    return Object.values(this.data.credentials)
  }

  get size() {
    return Object.keys(this.data.credentials).length
  }

  /** 验证成功后更新计数器（防重放）。 */
  updateCounter(credentialId, counter) {
    const entry = this.data.credentials[credentialId]
    if (entry === undefined) return
    entry.counter = counter
    this.#save()
  }

  /**
   * 作废一台设备。
   *
   * **删公钥 + 递增版本号**，两件一起做：
   *   · 删公钥挡住之后的新签名
   *   · 递增版本号让**已经发出去的票据**失效
   *
   * ## 关于「钥匙里那条还在」
   *
   * WebAuthn 没有删除 resident key 的 API。**但这不意味着我们只能干看着** ——
   * 我们可以**告诉用户该去删哪一条**：
   *
   *     绑定时把 userName 写成 `dsh:<hostId 短码>`（见 `passkey.js`）
   *     作废时返回这个值，让 UI 显示「请到安全密钥里删掉 dsh:ab12cd 这一条」
   *
   * 而「删干净了没有」是可验证的：**host 对同一把钥匙只应有一条记录**。
   * 用户删完之后再走一次注册 —— 若钥匙里还留着旧的，
   * `excludeCredentials` 会把它挡下来（浏览器报「已注册过」），
   * 那就说明没删掉。**这是自证的判据，不需要我们额外存什么。**
   */
  revoke(credentialId) {
    const entry = this.data.credentials[credentialId]
    if (entry === undefined) return false
    entry.ticketVersion += 1
    delete this.data.credentials[credentialId]
    this.#save()
    // **把 userName 一起返回**：UI 要用它告诉用户「去钥匙里删哪一条」。
    // 它同时也是「删干净了没有」的自证材料 —— 见上面那段注释。
    return {
      credentialId,
      revocation: {
        userName: entry.userName,
        // 同一把钥匙只应有一条记录，所以这条就是唯一的。
        hint: entry.userName === undefined
          ? '这把钥匙上可能还有一条旧记录，请在安全密钥管理器里按宿主名删除。'
          : `请到安全密钥管理器里删掉名为 ${entry.userName} 的条目。`,
      },
    }
  }

  /** 票据校验用：挡住「凭证已删但票据还在」的情形。 */
  ticketVersionFor(credentialId) {
    return this.data.credentials[credentialId]?.ticketVersion
  }
}
