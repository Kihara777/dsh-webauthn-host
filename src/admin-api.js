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
import { userHandleForHostId } from './host-id.js'
import { isAllowedReturnUrl } from './bind-api.js'

export class AdminApi {
  /**
   * @param {object} options
   * @param {import('./host-credentials.js').HostCredentialStore} options.credentials
   * @param {import('./account-tokens.js').ActiveCredentials} options.activeCredentials
   * @param {import('./bind-api.js').BindApi} [options.bindApi]
   */
  constructor({ credentials, activeCredentials, bindApi, passkey, hostId, fetchImpl }) {
    // 探测用。**注入是为了测试里不打真网络。**
    this.fetchImpl = fetchImpl ?? globalThis.fetch
    this.credentials = credentials
    this.activeCredentials = activeCredentials
    this.bindApi = bindApi
    this.hostId = hostId
    // **host 自己验 assertion** —— 所以它需要那个服务。
    this.passkey = passkey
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
  /** 中继交互的原始记录 —— **只在诊断里用**，不含密钥材料。 */
  getRelayTrace() {
    return Array.isArray(this.relayTrace) ? this.relayTrace.slice() : []
  }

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
        // **每把钥匙自己的中继**（2026-12-05）—— 地址是这条凭据的属性，
        // 不是全局设置，所以面板要能逐行显示它。
        serverOrigin: entry.serverOrigin ?? null,
        // ## **「已登记」不是「已连接」**（2026-12-07 她定的 B+C）
        //
        // 登记是一次性动作：它告诉中继「这台机器是谁」，做完就没有持续状态。
        // 而 `active` 说的是「此刻有 socket 连着」—— 两件事不能混。
        //
        // 所以这里多给一个字段，让界面能说清：
        //
        //     registered   已经在中继那边登记过（有设备 token）
        //     active       此刻有连接
        //
        // 而动作仍然是那个「按你能不能做来决定」的：
        // 待激活 → 启用，连着 → 断开，其余 → 作废。
        registered: this.credentials.getDeviceToken() !== undefined,
        // **每行只有一个主动作**：待激活 = 启用，正在用 = 断开，其余 = 作废。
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
  async activate(credentialId, { relayLogin, remember = false } = {}) {
    const entry = this.credentials.get(credentialId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }

    // ## 顺序：**先中继登录，成功才本地激活**（2026-11-30）
    //
    // 反过来的话会出现「看起来启用了但连不上」——
    // 而那时用户看到的是一个 active 的设备，却怎么都连不上，
    // 原因离他很远（中继那边根本没登录）。
    //
    // `relayLogin` 由调用方注入：它要做的是「用这把钥匙登录中继」，
    // 而那需要一次真实的 WebAuthn —— 不属于这一层。
    // **不给就等于跳过中继**（测试与离线场景）。
    let relay = { ok: true, skipped: true }
    if (relayLogin !== undefined) {
      relay = await relayLogin(entry, { remember })
      if (!relay.ok) {
        // **本地状态一个字不改** —— 保持 pending，让用户重试。
        return { ok: false, code: relay.code ?? 'RELAY_LOGIN_FAILED' }
      }
    }

    const result = this.credentials.activate(credentialId)
    if (!result.ok) return result
    return {
      ok: true,
      credentialId,
      status: 'active',
      relay,
      // **把「到底存下来没有」带出去** —— 面板要在勾了却没存住时说一句。
      ...(relay?.sessionPersisted === undefined ? {} : { sessionPersisted: relay.sessionPersisted }),
    }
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
   * 发起「连接中继」：**和绑定走同一条路**。
   *
   *     host 生成 authentication options（challenge 由 host 出）
   *         ↓ 塞进 fragment
   *     浏览器打开中继那张**纯静态**的登录页（#o= / #r=）
   *         ↓ 用户碰钥匙，assertion 在本地完成
   *     location.replace 跳回 host（#asm= 里带 assertion）
   *         ↓
   *     **中继从头到尾没见到任何数据**
   *
   * ## 为什么不用 /auth/passkey/start 那一页
   *
   * 那一页由中继出 challenge、中继验证 —— 数据要过中继。
   * 而我们的设计是**逻辑在本地做**。两条路分开：dsh-go 走那页，我们走静态页。
   */
  async beginConnect({ returnUrl, requestOrigin, credentialId }) {
    // ## 用**这把钥匙自己的**中继（2026-12-05）
    //
    // 原来读 `credentials.getServer()` —— 那是全局一格。
    // 而地址是每把钥匙的属性，所以必须从凭据里取。
    //
    // `credentialId` 缺省时退回「唯一那把可用的」：面板上只有一条
    // 连接入口，不该逼调用方猜。
    const entry = credentialId === undefined
      ? this.credentials.list().find((c) => c.status === 'active')
      : this.credentials.get(credentialId)
    if (entry === undefined) {
      // ## 「这把钥匙不在了」与「从来没绑过」要分开（2026-12-05）
      //
      // 它们给人的下一步完全不同：
      //
      //     CREDENTIAL_REVOKED   这把钥匙被作废了 —— 请重新绑定
      //     UNKNOWN_CREDENTIAL   这台机器上没有这把钥匙
      //
      // 而这一段的是**host 自己就知道**的那一类：还没开始碰钥匙，
      // 所以能立刻、确定地说出来。
      //
      // **中继那边的不认**（RELAY_LOGIN_REJECTED）含义更模糊 ——
      // 可能是失效，也可能是别的。那种情况不在这里冒充。
      return {
        ok: false,
        code: credentialId === undefined ? 'NO_ACTIVE_CREDENTIAL' : 'CREDENTIAL_REVOKED',
      }
    }
    // 找到了，但它待激活 —— 那是「还没启用」，也不是失效。
    if (entry.status !== 'active') {
      return { ok: false, code: 'CREDENTIAL_PENDING', credentialId: entry.credentialId }
    }
    // ## 老凭据的出路（2026-12-05，2026-12-06 补一处）
    //
    // 「地址随凭据走」是 12-05 才定的，在那之前绑定的凭据没有 `serverOrigin`。
    // 而它们本来是有中继的 —— 地址记在那一格「上次验证过的」里。
    //
    // **第二处补的是 12-06 的坑**：有一版把**完整跳转地址**
    // （…/api/webauthn/bind/page）存进了这条字段，而它该只是 origin。
    // 于是 beginConnect 在它后面再接登录路径，拼成
    //
    //     /api/webauthn/bind/page/api/webauthn/login/page   → NOT_IMPLEMENTED
    //
    // 所以这里**一律取 origin**：新数据本来就是 origin，老数据被这一步修正。
    const raw = entry.serverOrigin ?? this.credentials.getServer()?.origin ?? undefined
    if (raw === undefined) return { ok: false, code: 'SERVER_NOT_SET' }
    let server
    try {
      server = new URL(raw).origin
    } catch {
      return { ok: false, code: 'SERVER_NOT_SET' }
    }
    if (!isAllowedReturnUrl(returnUrl, requestOrigin)) {
      return { ok: false, code: 'RETURN_URL_NOT_ALLOWED' }
    }
    // ## **options 由中继出**（2026-12-06 修）
    //
    // 原来这里用 host 自己的 `passkey.beginLogin()` 生成 challenge，
    // 而中继的 `finish` 会去**它自己的挑战池**里找那一个 —— 找不到。
    //
    // 也就是说：challenge 必须由**验它的那一方**签发。
    // 这是「中继出 challenge、中继验证」那条原始设计的落点，
    // 而我一直在 host 这边造它。
    const base = server.replace(/\/$/, '')
    let options
    try {
      // **顺手把钥匙交上去**（2026-12-07）：
      // 中继要验「登录的人是本人」，就得有那把公钥。而它不能在绑定阶段拿到
      // （绑定不经过中继），所以在这条链最早的入口交一次。
      //
      // 中继不验证这一份的真实性 —— 「这把钥匙属于这台 host」是 host 的判断。
      // **用 entry** —— 它就是这次连接选中的那把（credentialId 缺省时是唯一可用的那把）。
      const credentialForRelay = entry
      const res = await fetch(base + '/api/webauthn/login/begin', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(credentialForRelay === undefined ? {} : {
          key: {
            credentialId: credentialForRelay.credentialId,
            publicKey: credentialForRelay.publicKey,
            transports: credentialForRelay.transports ?? [],
            hostId: this.hostId,
          },
        }),
      })
      const text = await res.text()
      if (!res.ok) {
        let code = 'RELAY_BEGIN_FAILED'
        try { code = JSON.parse(text).error.code ?? code } catch { /* 非 JSON 用默认 */ }
        return { ok: false, code, detail: text.slice(0, 200) }
      }
      options = JSON.parse(text)
    } catch (error) {
      return { ok: false, code: 'RELAY_UNREACHABLE', detail: String(error).slice(0, 160) }
    }
    const pendingId = this.connectSessionsApi.create({
      returnUrl,
      // **challenge 就在 options 里** —— 记下来是为了 complete 时比对。
      challenge: options.challenge,
      server,
    })
    const encoded = Buffer.from(JSON.stringify(options), 'utf8').toString('base64url')
    // **一切能藏的都在 fragment 里**：pendingId、options、回调地址。
    //
    // 2026-12-02：不再用 `m=get` 选分支 —— 登录有自己的页面。
    // **意图写在页面名字里**，而不是藏在 URL 参数里。
    const url = base + '/api/webauthn/login/page#p=' + encodeURIComponent(pendingId)
      + '&o=' + encodeURIComponent(encoded)
      + '&r=' + encodeURIComponent(returnUrl)
    return { ok: true, url, pendingId }
  }

  /**
   * 「连接中继」第二步：**把 assertion 交给中继，换设备 token**。
   *
   *     assertion（本地完成，从 fragment 回来）
   *         ↓ passkey.finishLogin —— **host 自己验**（challenge 是它出的）
   *         ↓ 中继的 /auth/login（凭账号登录拿账号 token）
   *         ↓ /devices/register-grant → userHandle
   *         ↓ /devices/register → 设备 token
   *
   * ## 为什么 host 自己验 assertion
   *
   * challenge 是 host 出的，**只有 host 知道它对应哪一次请求**。
   * 而「本地验」意味着中继即使被攻破，也没法伪造一次登录 —— 它连
   * challenge 都看不到。
   *
   * 而中继那边仍要收一次账号登录：**设备 token 必须由中继发**，
   * 那是它在网络上的身份凭证。所以两次验证不是重复，是两个不同的判断：
   *
   *     host 这边验   「这把钥匙确实碰了，且碰的是我出的挑战」
   *     中继那边验   「这个账号确实持有这把钥匙的注册记录」
   */
  async completeConnect({ pendingId, credential, identityKey, remember = false }) {
    const entry = this.connectSessionsApi.consume(pendingId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_PENDING' }

    // ## **host 不再自己验这一次**（2026-12-06 修）
    //
    // 上一版让 host 用 `passkey.finishLogin` 再验一遍 —— 而 options
    // 现在由**中继**出，所以 assertion 里的 challenge 是**中继的**，
    // host 的挑战池里没有它：
    //
    //     INVALID_CHALLENGE, detail="unknown_challenge"
    //
    // 也就是说：**验它的是中继**。host 这边该做的是把它交过去，
    // 让中继验完给出 token；host 只信「中继说验过了」。
    //
    // 那把钥匙确实来自这台机器这件事，由下一跳的 `devices/grant` 保证：
    // 中继用 credentialId 反推 userHandle，再和已登记的 host 对上。
    const verifiedCredentialId = credential.id ?? credential.rawId ?? null
    return this.#registerWithRelay({
      server: entry.server,
      hostId: this.hostId,
      identityKey,
      verifiedCredentialId,
      remember,
      assertion: credential,
    })
  }

  /**
   * **注销登记**（2026-12-07）—— 与「断开」是两件事。
   *
   *     断开    有 socket 时断掉那条连接（随时可以再连）
   *     注销    让中继忘掉这台机器（下次要重新走一遍登记）
   *
   * 而它们共用一个前提：**这是本机主动做的，不依赖外部**。
   * 登记录在 host 本地的 `deviceToken` 上，清掉它就等于「本机不再认为自己登记过」。
   *
   * 中继那边呢？它的设备表里有这台机器 —— 但那不影响安全性：
   * 没有 token 就开不了隧道，那条登记是个孤儿。
   * **而「删掉别人的记录」需要对方的授权，那不该由本地动作顺手做。**
   */
  async unregister() {
    const token = this.credentials.getDeviceToken()
    if (token === undefined) {
      return { ok: false, code: 'NOT_REGISTERED', hint: '这台机器还没有在中继那边登记。' }
    }
    this.credentials.setDeviceToken(null)
    return { ok: true }
  }

  /** 走完「拿账号 token → register-grant → register」那三步。 */
  async #registerWithRelay({ server, hostId, identityKey, verifiedCredentialId, remember = false, assertion }) {
    const base = server.replace(/\/$/, '')
    // ## 中继登录：走 **passkey/finish**，不是 /login/session（2026-12-06 修）
    //
    // `/login/session` 是**密码登录**那条（它查 email / password）。
    // 而我们要的是「用这把已经验过的钥匙换一个账号 token」——
    // 中继那边对应的端点是 `login/finish`：它再验一次 assertion，
    // 然后调 `login({ passkeyAccount, credentialId })` 签出 token。
    //
    // 之前这里调 password 那条，于是永远 401 —— 而 host 把它报成
    // RELAY_LOGIN_REJECTED，看起来像「钥匙被拒」，其实是**打错了端点**。
    let accountToken
    try {
      const res = await fetch(base + '/api/webauthn/login/finish', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        // **把 assertion 原样交过去** —— 中继要用它验一次。
        body: JSON.stringify({ credential: assertion }),
      })
      const text = await res.text()
      if (!res.ok) {
        let code = 'RELAY_LOGIN_REJECTED'
        try { code = JSON.parse(text).error.code ?? code } catch { /* 非 JSON 用默认 */ }
        return { ok: false, code, status: res.status, detail: text.slice(0, 200) }
      }
      accountToken = JSON.parse(text).token
    } catch (error) {
      return { ok: false, code: 'RELAY_UNREACHABLE', detail: String(error).slice(0, 160) }
    }

    // **把这把钥匙的公钥交给中继** —— 它以后要用它验登录。
    // 取不到就交空：那一次中继记不下，而下次连接会再交一遍（它不覆盖已存在的）。
    const entryForKey = this.credentials.get(verifiedCredentialId)
    const key = entryForKey === undefined
      ? undefined
      : {
          credentialId: entryForKey.credentialId,
          publicKey: entryForKey.publicKey,
          transports: entryForKey.transports ?? [],
        }
    const grant = await this.relayRegisterGrant({ relayToken: accountToken, hostId, key })
    if (!grant.ok) return grant
    // **remember 一路传到底** —— 用户勾的选择不能在中途丢掉。
    const reg = await this.relayRegister({ relayToken: accountToken, hostId, identityKey, remember })
    if (!reg.ok) return reg
    return { ok: true, userHandle: grant.userHandle, sessionPersisted: reg.sessionPersisted === true }
  }

  /**
   * 向中继撤销一条设备登记。
   *
   * ## 不需要用户碰钥匙
   *
   * 中继的 `/login/session` 只认 `credentialId` —— 那是 host 已经建立过的
   * 信任（凭据库里有）。所以她说的「不需要用户做操作」成立：
   * **这一路纯粹是 host 与中继之间的事。**
   */
  async revokeAtRelay(server, credentialId, hostId) {
    const base = server.replace(/\/$/, '')
    let accountToken
    try {
      const res = await fetch(base + '/api/webauthn/login/session', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ credentialId, deviceId: hostId }),
      })
      if (!res.ok) return { ok: false, code: 'RELAY_LOGIN_REJECTED' }
      accountToken = (await res.json()).token
    } catch {
      return { ok: false, code: 'RELAY_UNREACHABLE' }
    }
    try {
      const res = await fetch(base + '/api/webauthn/devices/' + encodeURIComponent(hostId), {
        method: 'DELETE',
        headers: { authorization: 'Bearer ' + accountToken },
      })
      if (!res.ok) {
        let code = 'REVOKE_REJECTED'
        try {
          const body = await res.json()
          if (body?.error?.code) code = body.error.code
        } catch { /* 没有 body 就用默认码 */ }
        return { ok: false, code }
      }
      return { ok: true }
    } catch {
      return { ok: false, code: 'RELAY_UNREACHABLE' }
    }
  }

  /**
   * **重新生成 hostId**（2026-12-05 她定的功能）。
   *
   * ## 顺序（她定的）
   *
   *     ① 断开登录      ← 零存储时中继自己会丢掉那条登记；
   *                       自动登录的情况才需要一次退出请求
   *     ② 本地清空       ← 凭据 + 设备 token
   *     ③ 换 hostId
   *
   * **不需要用户碰一次钥匙。** 她要的是「弹个浮窗说正在执行即可」。
   *
   * ## 撤不掉也没关系
   *
   * 钥匙全丢时就无法向中继证明身份 —— 而它并不妨碍操作：
   * 对服务器而言那只是一个**无效凭据**，登录时间过期后会被自动删掉。
   *
   * ## 权限
   *
   * 只在 host 页面上允许（`isClientPage` 为假的请求）——
   * 等于换身份，远端的持有者不该有这个权。**而那层把关在 handler 里。**
   */
  async regenerateHostId() {
    const revoked = []
    const failed = []
    // ① 尽量先销账：用每一把还活着的钥匙去撤销它自己的中继登记。
    for (const entry of this.credentials.list()) {
      const server = entry.serverOrigin
      if (server === undefined) continue
      try {
        const done = await this.revokeAtRelay(server, entry.credentialId, entry.hostId)
        if (done.ok) revoked.push(entry.credentialId)
        else failed.push({ credentialId: entry.credentialId, code: done.code })
      } catch (error) {
        failed.push({ credentialId: entry.credentialId, code: 'NETWORK' })
      }
    }
    // ② 本地清空 + 换身份
    const result = this.credentials.regenerateHostId()
    return {
      ok: true,
      hostId: result.next,
      previous: result.previous,
      revoked,
      // **撤不掉的照实说出来** —— 她说那些会因登录过期被自动删，
      // 而那正是「不假装干净」该有的说法。
      failed,
    }
  }

  /**
   * 问中继「你支不支持自动登录」。
   *
   * ## 为什么由 host 转一手
   *
   * 面板跑在 host 的页面上（harukax.lan），而中继在 dsh.g41.moe ——
   * **跨源请求会被浏览器拦**（中继没开 CORS，也不该开）。
   *
   * 所以面板问 host，host 带着服务端身份去问中继。**中继那边它是匿名的只读端点。**
   *
   * ## 取不到就是「不支持」
   *
   * 宁可把复选框置灰，也不要让它勾了没效果 ——
   * 那比「功能不可用」更糟，因为用户以为它生效了。
   */
  async relayAutoLoginAvailable() {
    const server = this.credentials.getServer()?.origin
    if (server === undefined) return false
    try {
      const res = await fetch(server.replace(/\/$/, '') + '/api/webauthn/info')
      if (!res.ok) return false
      const info = await res.json()
      return info.autoLoginAvailable === true
    } catch {
      return false
    }
  }

  /**
   * 用账号 token 问中继「这台机器是谁」。
   *
   * 中继那边会拿 token 里的 credentialId 去查 userHandle ——
   * 也就是**用哪把钥匙登录的，就登记哪台机器**。
   */
  async relayRegisterGrant({ relayToken, hostId, key }) {
    // **记下中继的原始回应**（2026-12-06）—— 诊断用。
    // 一个错误码被透传上来时，我需要知道它来自哪条路径、
    // 中继到底回了什么，而不是继续猜。
    const trace = (this.relayTrace ??= [])
    const note = (entry) => {
      trace.push(entry)
      if (trace.length > 10) trace.shift()
    }
    // **中继地址来自凭据库**（用户在面板上填的那份）。
    const server = this.credentials.getServer()?.origin
    if (server === undefined) return { ok: false, code: 'SERVER_NOT_SET' }
    if (typeof relayToken !== 'string' || relayToken === '') {
      return { ok: false, code: 'INVALID_MESSAGE' }
    }
    try {
      const res = await fetch(server.replace(/\/$/, '') + '/api/webauthn/devices/grant', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${relayToken}` },
        // **hostId 由 host 自己带上去**（2026-12-06）。
        // 中继不查任何库 —— 它用 sha256(hostId) 算出 userHandle，纯计算。
        //
        // **钥匙也在这里交给中继**（2026-12-07）：
        // 绑定只在 host 这边发生，而中继要验「登录的人是本人」，
        // 就得有那把钥匙的公钥。首次连接时交一次，之后它自己存着。
        body: JSON.stringify({ hostId, ...(key === undefined ? {} : { key }) }),
      })
      const text = await res.text()
      if (!res.ok) {
        // **把中继的错误码带回去**：403 是「密码登录说不清哪台机器」，
        // 404 是「这把钥匙没有对应的 host」，两种处置不同。
        let code = 'RELAY_REJECTED'
        try { code = JSON.parse(text).error.code ?? code } catch { /* 不是 JSON 就用默认 */ }
        note({ at: new Date().toISOString(), url: 'devices/grant', status: res.status,
          code: code, body: text.slice(0, 300) })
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
  async relayRegister({ relayToken, hostId, identityKey, remember = false }) {
    const server = this.credentials.getServer()?.origin
    if (server === undefined) return { ok: false, code: 'SERVER_NOT_SET' }
    try {
      const res = await fetch(server.replace(/\/$/, '') + '/api/webauthn/devices', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${relayToken}` },
        body: JSON.stringify({
          v: 1,
          // **用户的「自动登录」选择**。中继据此决定存不存会话。
          remember: remember === true,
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

      // ## 把「到底存下来没有」交出去（2026-12-01）
      //
      // 用户勾了自动登录，而中继存不住（没开持久化）时，**必须让他知道**。
      // 否则他以为勾上了，重启后一切照旧丢失 —— 而没有任何提示。
      //
      // 那是我们允许的最坏一种失败：**看起来生效了，实际没有。**
      return { ok: true, sessionPersisted: tokens.sessionPersisted === true }
    } catch (error) {
      return { ok: false, code: 'RELAY_UNREACHABLE', detail: String(error).slice(0, 160) }
    }
  }

  /**
   * 记下「最近一次验证通过的中继地址」。
   *
   * ## 语义变了（2026-12-05 她定的）
   *
   * 原来它是「设置里那台中继」—— 一份全局默认值，**而它构成了两个问题**：
   *
   *     没有钥匙时也能看见「连接中继」
   *     换一次地址，之前绑定的钥匙就全错位
   *
   * 现在：地址是**每把钥匙各自的属性**（绑定时定下）。这一格只剩
   * 「下次添加钥匙时预填」这个用途，**不参与任何绑定决策**。
   */
  rememberVerifiedServer(server) {
    this.credentials.setLastVerifiedServer({ origin: server })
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
  // 只留 origin：路径由我们决定（/api/webauthn/bind/page）。
  return url.origin
}
