/**
 * 绑定 API —— host 端发起一次绑定，并把结果交回。
 *
 * ## 它为什么在 host 端而不是 server 端
 *
 * 中继是公网入口，**它上面任何管理界面都是扩大了的攻击面**。
 * 而 host 在本地、只有主人能碰 —— 管理动作放那里，权限天然收敛。
 *
 * ## 四个端点
 *
 *     POST /admin/bind/begin       发起（生成 pendingId）
 *     POST /admin/bind/authorize   用**已绑定的旧凭据**授权这次绑定
 *     GET  /admin/bind/state       页面上看看当前状态（轮询与调试用）
 *     POST /admin/bind/complete    从 server 页回调过来，完成绑定
 *
 * ## 两种模式，一个模块
 *
 *     「就地」   host 自己有 WebAuthn 能力（比如本机浏览器直接开 admin 页）
 *     「跳转」   302 到 server 页，用户在那里碰钥匙，再 302 回来
 *
 * **本模块只负责状态机**，跳转与渲染是 HTTP 层的事 —— 这样它能脱离网络被测。
 */
import { BINDING_TTL_MS } from './binding-sessions.js'

/**
 * returnUrl 白名单。
 *
 * **这一条不做的话就是开放重定向**，而参数里带着一次性的 pendingId ——
 * 攻击者能把一次绑定引到自己那边完成。
 *
 * 白名单的判据**不是「看起来像本地地址」**，而是「与本次 host 的身份一致」：
 *   · localhost / 127.0.0.1 的任意端口（本机管理页）
 *   · 显式配置的 host 地址（她可能通过局域网域名访问 admin）
 */
/**
 * `returnUrl` 是否可接受。
 *
 * ## 判据：**跳回请求自己来的那个 origin**（2026-11-28 她定的）
 *
 * 原来是一份写死的白名单（localhost / 127.0.0.1 / 配置的主机名）。
 * 那份名单有两个问题：
 *
 *   · 用户在局域网域名下打开面板（harukax.lan），就永远绑不了
 *   · 名单要人维护，而它维护的唯一目的就是防开放重定向
 *
 * 而 `returnUrl` 的用处只有一个：**跳回 host 自己的面板**。
 * 所以真正的判据是「它是不是当前请求的 origin」——
 *
 *     从哪来的请求，就只能跳回哪
 *
 * 攻击者把 returnUrl 指到别处，origin 就对不上，直接拒。
 * **不需要维护名单，也没有开放重定向的空间。**
 *
 * @param {string} value 待校验的 returnUrl
 * @param {string} requestOrigin 当前请求的 origin（例如 `http://harukax.lan:8625`）
 */
export function isAllowedReturnUrl(value, requestOrigin) {
  if (typeof value !== 'string' || typeof requestOrigin !== 'string') return false
  let url
  try {
    url = new URL(value)
  } catch {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  // **不允许带凭据**：`http://user:pass@host/` 这种形态能把跳转变成钓鱼。
  if (url.username !== '' || url.password !== '') return false
  // **同源**才放行 —— 这一条同时挡住了开放重定向与跨站跳转。
  return url.origin === requestOrigin
}

export class BindApi {
  /**
   * @param {object} options
   * @param {import('./binding-sessions.js').BindingSessions} options.sessions
   * @param {import('./passkey.js').PasskeyService} options.passkey
   * @param {import('./host-credentials.js').HostCredentialStore} options.credentials
   * @param {string} options.hostId    本机的 deviceId
   * @param {string} options.bindBaseUrl  **兜底**的中继地址（形如 https://relay.example）。
 *   **正常情况下不该用到它** —— 用户设过中继就用那个，没设就该明确报错。
   * @param {string[]} [options.returnUrlAllowlist]  额外的允许回调主机名
   * @param {() => Date} [options.now]
   */
  constructor({ sessions, passkey, credentials, hostId, bindBaseUrl, allowedServers = [], returnUrlAllowlist = [], now }) {
    this.sessions = sessions
    this.passkey = passkey
    this.credentials = credentials
    this.hostId = hostId
    this.bindBaseUrl = bindBaseUrl
    this.allowedServers = allowedServers
    this.returnUrlAllowlist = returnUrlAllowlist
    this.now = now ?? (() => Date.now())
    /** 已完成的结果，等页面来取。**取走即删**。 */
    this.results = new Map()
  }

  /**
   * ① 发起一次绑定。
   *
   * **已经有旧凭据时，这次会话是 frozen 的** —— 必须先 authorize。
   * 首次绑定（`credentials.size === 0`）没有旧凭据可授权，
   * 那时只能靠物理在场：能点这个按钮的人就是能碰这台机器的人。
   */
  async begin({ returnUrl, label, serverUrl, requestOrigin }) {
    if (!isAllowedReturnUrl(returnUrl, requestOrigin)) {
      return { ok: false, code: 'RETURN_URL_NOT_ALLOWED' }
    }
    // ## 没给 serverUrl 就用记住的那台（2026-12-02 修）
    //
    // 回退本来放在 `AdminApi.startBinding` 里，而**进入 begin 的入口有两条**：
    //
    //     管理入口  /api/webauthn/bind      → startBinding（有回退）
    //     匿名入口  /api/webauthn/bind/begin → **直接调 begin（没有回退）**
    //
    // 而面板按钮走的是匿名入口 —— 于是 `serverUrl` 是 undefined，
    // 而 `bindBaseUrl` 的默认值又被我拿掉了，直接落到 SERVER_NOT_ALLOWED。
    //
    // **回退该放在这里**，因为这是两条路的汇合点。放在上游注定漏一条。
    const isFirstBind = this.credentials.size === 0
    // **先解析中继地址**：rpID 要从它取，而 options 又需要 rpID。
    // 顺序反了的话 reference error —— 而那种错在测试里是一行 `Cannot access
    // 'base' before initialization`，看着不像「顺序问题」。
    // 用户设过中继就用它 —— 用户的选择优先于任何配置兜底。
    const remembered = this.credentials.getServer?.()?.origin
    const base = this.#resolveServer(serverUrl ?? remembered)
    if (base === undefined) return { ok: false, code: 'SERVER_NOT_ALLOWED' }
    // **options 必须在这里生成**：challenge 要放进 fragment，而它由
    // PasskeyService 出。生成一次、用一次，不留在任何共享状态里。
    // **rpID 就是中继域名的 hostname**（2026-11-28 修）。
    //
    // 绑定页跑在那个域名下，而浏览器要求 rp.id 必须是当前域或其后缀。
    // 从配置里读是错的 —— 那份配置说的是「面板自己的域名」，
    // 而绑定发生在**中继**的域名下。同一个值我们已经在跳转地址里用过，
    // 就直接从它取。
    // **rpID 与 origin 都从中继地址取**（2026-11-28 修第二次）。
    //
    // 两者说的是同一件事——「绑定发生在哪个网站」：
    //
    //     rpID   必须是那个网站的域名（浏览器强制）
    //     origin 就是那个网站的完整 origin（验证时比对）
    //
    // 从配置里读是错的：配置说的是 host 自己的部署环境（harukax.lan），
    // 而绑定页跑在中继那边（dsh.g41.moe）。上一次我只改了 rpID，
    // 于是 rp.id 对了、而 expectedOrigin 还对不上 —— 表现是
    // `VERIFICATION_FAILED`，**钥匙里存下了记录，但 host 验不过**。
    const serverUrl_ = new URL(base)
    const rpID = serverUrl_.hostname
    const expectedOrigin = serverUrl_.origin
    const { options, userHandle } = await this.passkey.beginRegistration({
      hostId: this.hostId,
      displayName: label,
      rpID,
      origin: expectedOrigin,
      // **排除列表来自 host 的凭据库** —— 那是唯一知道「哪些钥匙已经绑过」的地方。
      // PasskeyService 自己的内存表重启就空，读它等于永远不排除。
      excludeCredentials: this.credentials.list().map((c) => ({
        id: c.credentialId,
        // transports 有就给 —— 验证器据此决定用哪条接口去连。
        ...(Array.isArray(c.transports) && c.transports.length > 0 ? { transports: c.transports } : {}),
      })),
    })
    const session = this.sessions.create({
      hostId: this.hostId,
      returnUrl,
      label,
      challenge: options.challenge,
      requiresAuthorization: !isFirstBind,
      // ## **这次绑定用的中继地址要存进会话**（2026-12-06 修）
      //
      // 上一版我在 `put()` 里写了 `serverOrigin: session.server`，
      // 而 session 里**从来没存过 server** —— 于是那个字段一直是 undefined，
      // 新绑定照样显示「(未记录中继)」。
      //
      // ## 存的是**中继的 origin**，不是那个完整跳转地址（2026-12-06）
      //
      // `base` 是 `#resolveServer` 返回的**带路径**的跳转地址
      // （…/api/webauthn/bind/page）。而凭据里该记的是「这台中继是谁」。
      //
      // 混用的后果：`beginConnect` 在它后面再拼登录路径，于是
      //
      //     /api/webauthn/bind/page/api/webauthn/login/page
      //
      // ——NOT_IMPLEMENTED。
      server: new URL(base).origin,
    })
    // userHandle 要留着 —— complete 时校验用。
    session.userHandle = userHandle
    session.rpID = rpID
    session.expectedOrigin = expectedOrigin
    session.options = options
    // 拼给浏览器的那条地址 —— pendingId 与 returnUrl 都在查询串里。
    // ## 一切能藏的，都藏在 fragment 里（2026-11-28 定稿）
    //
    // `#` 之后的**不发给服务器** —— 这是浏览器的规矩，不是我们的实现。
    // 所以中继收到的是 `GET /passkey/bind`，没有 query、没有 fragment：
    // **它连 pendingId 都看不到。**
    //
    // 里面放三样：
    //   p  pendingId        host 用来找回自己那次登记
    //   c  challenge        host 生成、存本地；中继从没碰过
    //   r  returnUrl        绑完之后浏览器直接跳回这里
    // ## 服务器地址由**发起绑定的人**指定（2026-11-28 她定的）
    //
    // 插件不该默认假定一台服务器。理由有两个：
    //
    //   · 别人的部署不该被我们的默认值牵着走
    //   · **同一把钥匙可以绑多台服务器** —— 每台是不同的 rpID，
    //     resident key 里各占一条，互不干扰
    //
    // 校验在这里做，而不是交给浏览器：
    //   · 必须是 https（WebAuthn 要安全上下文）
    //   · 必须落在 `allowedServers` 里（默认空 = 只接受配置里那台）
    const redirectUrl = new URL(base)
    // **整份 options 进 fragment**（2026-11-28 她确认代价可接受）。
    //
    // 原来只放 challenge，绑定页于是自己编了一份 user —— 结果钥匙里记下的
    // 是 `dsh-remote`，而设计要的是 hostId 与 host name。
    //
    // options 里有几处二进制（user.id、challenge），JSON 里是 base64url 字符串，
    // **由绑定页自己解码**。这样数据仍然只在浏览器与 host 之间流动，
    // 中继看不到任何一个字节。
    const optionsEncoded = Buffer.from(JSON.stringify({
      // 只挑宿主需要的那几样；不要整份 options 原样塞 —— 里面可能有
      // 与本次绑定无关的字段，塞进去只是让 URL 更长。
      rp: options.rp,
      user: options.user,
      challenge: options.challenge,
      pubKeyCredParams: options.pubKeyCredParams,
      excludeCredentials: options.excludeCredentials,
      authenticatorSelection: options.authenticatorSelection,
      timeout: options.timeout,
      attestation: options.attestation,
    })).toString('base64url')

    const hash = new URLSearchParams({
      p: session.id,
      r: returnUrl,
      // `o` = options。保留 `c` 是为了让旧的绑定页仍能工作 —— 它只读 challenge。
      o: optionsEncoded,
      c: options.challenge,
    })
    redirectUrl.hash = hash.toString()
    return {
      ok: true,
      pendingId: session.id,
      state: session.state,
      expiresAt: session.expiresAt,
      redirectUrl: redirectUrl.href,
      // **options 也要给浏览器**：它要拿这个去调 create()。
      // 而它和 challenge 一样，只在浏览器与 host 之间流动。
      options,
      // **首次绑定要告诉用户「为什么不用授权」** —— 否则界面上少一步会显得像漏了。
      authorizationRequired: !isFirstBind,
    }
  }

  /**
   * ② 用旧凭据授权这次绑定。
   *
   * 调用方先做一次 `navigator.credentials.get()`，把 assertion 交给这里验证；
   * 验证通过才把会话从 frozen 推到 ready。**这是「发起者 = 执行者」的落点。**
   */
  async authorize({ pendingId, assertion }) {
    const session = this.sessions.get(pendingId)
    if (session === undefined) return { ok: false, code: 'UNKNOWN_OR_EXPIRED' }
    // **授权也发生在中继域名下** —— 用会话里记着的那两个值。
    const verified = await this.passkey.finishLogin({
      response: assertion,
      expectedOrigin: session.expectedOrigin,
      expectedRPID: session.rpID,
    })
    if (!verified.ok) return { ok: false, code: verified.code ?? 'VERIFICATION_FAILED' }
    // **必须验证过的那把凭据确实属于本 host** —— 否则拿别处的钥匙也能授权。
    const entry = this.credentials.get(verified.credentialId)
    if (entry === undefined) return { ok: false, code: 'UNKNOWN_CREDENTIAL' }
    const authorized = this.sessions.authorize(pendingId)
    if (!authorized.ok) return { ok: false, code: authorized.reason }
    return { ok: true, state: authorized.session.state, account: verified.account }
  }

  /**
   * 把用户给的服务器地址解析成绑定的跳转地址。
   *
   * `null` 表示拒绝 —— **调用方必须检查**，不检查就会拿 undefined 去 new URL。
   */
  #resolveServer(serverUrl) {
    // ## 没设中继时**明确拒绝**，不用写死的兜底地址（2026-12-01 修）
    //
    // 原来这里 fallback 到 `bindBaseUrl`，而它的默认值是
    // `https://dsh.g41.moe/passkey/bind` —— **一台写死的中继**。
    //
    // 后果：用户设了别台中继，绑定却仍往 dsh.g41.moe 跳；
    // 而更糟的是**它掩盖了配置缺失** —— 用户没配时不报错，
    // 而是静默跳到一台错的中继上，然后在那里失败。
    //
    // 现在：用户设过就用它；没设就是 SERVER_NOT_SET。
    // `bindBaseUrl` 仍然存在，但只在**显式配置**时才算数。
    const raw = serverUrl ?? this.bindBaseUrl
    if (raw === undefined) return undefined
    let url
    try {
      url = new URL(raw)
    } catch {
      return undefined
    }
    // **必须 https**：绑定页要在安全上下文里跑 WebAuthn，http 下
    // navigator.credentials 直接不存在，而那个报错完全看不出是这个原因。
    if (url.protocol !== 'https:') return undefined
    if (url.username !== '' || url.password !== '') return undefined
    // 白名单：空列表表示「只认配置里那台」。
    if (this.allowedServers.length > 0 && !this.allowedServers.includes(url.origin)) {
      return undefined
    }
    // **白名单存在时才校验白名单**（2026-11-28 改）。
    //
    // 原来的逻辑是「名单为空 + 显式指定 = 拒」，那是错的：
    // 现在 serverUrl 一定来自用户在面板上设过的地址（并且探测通过），
    // 而不是一个来路不明的值。**空名单意味着「不额外限制」，
    // 不是「只认配置里那台」。**
    //
    // 名单非空时仍然严格校验 —— 那是部署方主动加的限制。
    // **路径是我们自己定的**，而主机来自用户设置的中继地址。
    url.pathname = '/api/webauthn/bind/page'
    return url.href
  }

  /** ③ 状态查询 —— 页面轮询与调试用。**不返回任何密钥材料**。 */
  state(pendingId) {
    const session = this.sessions.get(pendingId)
    if (session === undefined) return { ok: false, code: 'UNKNOWN_OR_EXPIRED' }
    return {
      ok: true,
      state: session.state,
      hostId: session.hostId,
      label: session.label,
      expiresAt: session.expiresAt,
    }
  }

  /**
   * ④ 完成绑定（从 server 页回调过来）。
   *
   * **顺序很重要**：先校验会话、再验 attestation、最后才消费。
   * 反过来写的话，一次失败的 attestation 会把 pendingId 吃掉，
   * 用户只能重来一遍 —— 而失败往往只是他碰错了钥匙。
   */
  async complete({ pendingId, credential }) {
    const session = this.sessions.get(pendingId)
    if (session === undefined) return { ok: false, code: 'UNKNOWN_OR_EXPIRED' }
    if (session.state !== 'ready') return { ok: false, code: 'NOT_AUTHORIZED' }

    const verified = await this.passkey.finishRegistration({
      response: credential,
      userHandle: session.userHandle,
      // **验证也要用同一个 rpID** —— 否则自己生成的那份 options
      // 和自己验的那次对不上，而表现是「碰了钥匙但验证失败」。
      expectedRPID: session.rpID,
      expectedOrigin: session.expectedOrigin,
    })
    if (!verified.ok) return { ok: false, code: verified.code ?? 'VERIFICATION_FAILED' }

    this.credentials.put({
      credentialId: verified.credentialId,
      publicKey: verified.publicKey,
      counter: verified.counter ?? 0,
      name: session.label,
      hostId: this.hostId,
      userName: verified.userName,
      displayName: verified.displayName,
      transports: verified.transports,
      // **把这次绑定的中继地址写进凭据**（2026-12-05）
      //
      // 地址是每把钥匙各自的属性。不写的话：
      //
      //     面板显示「（未记录中继）」
      //     「连接中继」取不到地址 → 按钮不出现
      //
      // 而 session 里明明有 —— 那是这次绑定验证过的地址。
      serverOrigin: session.server,
    })
    // **验完才消费**：失败的那次不会浪费掉一次绑定机会。
    const consumed = this.sessions.consume(pendingId)
    if (!consumed.ok) return { ok: false, code: consumed.reason }

    const result = { ok: true, credentialId: verified.credentialId, label: session.label }
    // 结果留给页面来取（回调页可能已经关了），**取走即删**。
    this.results.set(pendingId, result)
    return result
  }

  /** ⑤ 页面来取结果。**取走即删**。 */
  takeResult(pendingId) {
    const result = this.results.get(pendingId)
    if (result === undefined) return { ok: false, code: 'NO_RESULT' }
    this.results.delete(pendingId)
    return result
  }
}

export { BINDING_TTL_MS }
