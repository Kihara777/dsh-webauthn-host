/**
 * dsh-passkey —— Host 侧的 passkey 设备绑定。
 *
 * ## 它承载什么
 *
 * 只承载**安全密钥**这一件事：绑定、查看、作废、断开。
 * **不碰 ds-harness-remote 的协议** —— 那是另一个包的事，
 * 早期阶段不把两个东西捆在一起（2026-11-28 她定的）。
 *
 * ## 为什么挂在 dsh 的 webServer 上
 *
 * 不占额外端口、不走反代旁路、**origin 自动就是 dsh 的 origin** ——
 * 而 WebAuthn 的 rpID 校验就是按 origin 来的，这一条省掉了整个
 * 「host 在 localhost 绑、client 在公网域名用」的命名空间问题。
 *
 * ## 鉴权分层
 *
 *     /api/passkey/admin/*   auth: 'required'  ← 管理动作，必须已登录 dsh
 *     /api/passkey/bind/*    auth: 'anonymous' ← 首次绑定，但 handler 里判回环
 *
 * 首次绑定时用户还没有任何设备，因此不可能已登录 —— 那时唯一的
 * 可信来源是**物理在场**：请求来自回环地址。
 */
import os from 'node:os'
import { HostCredentialStore } from './src/host-credentials.js'

/** 系统主机名 —— 取不到就空串，**不猜**。 */
function hostnameOf() {
  try {
    return os.hostname()
  } catch {
    return ''
  }
}
import { ActiveCredentials } from './src/account-tokens.js'
import { BindingSessions } from './src/binding-sessions.js'
import { BindApi } from './src/bind-api.js'
import { AdminApi } from './src/admin-api.js'
import { PasskeyService } from './src/passkey.js'
import { handle, whenFinished } from './src/handler.js'
import { HostDialer } from './src/dialer.js'

export const name = 'passkey'

// **用数组形态**（2026-11-28 第三次踩在这里）。
//
// 日志里两次：
//     pending (waiting for service: optional)   ← 对象形态 optional
//     pending (waiting for service: required)   ← 对象形态 required
//
// 两次都停在 pending，而 `dsh-api-balance` 用的是**数组形态**：
//     export const inject = ["connection", "webServer"];
//
// 说明这个版本读的是数组形态；对象形态的 `required` 它不认识，
// 于是名字解析不出来，永远等下去。
// **要连 `connection` 一起 inject**（2026-11-28 第四次踩在这里）。
//
// 只写 `['webServer']` 时插件停在 pending；而 dsh-api-balance 写的是
// `['connection', 'webServer']` —— `webServer` 这个服务是由 connection
// 那条链路带出来的，**不先 inject 它，webServer 永远不会就绪**。
export const inject = ['connection', 'webServer']

export function apply(ctx, config = {}) {
  // required 之后这里一定能拿到；拿不到说明约定被破坏，**该炸就炸**。
  // 静默 return 的代价是「界面显示已加载、路由一条没挂」，而那种状态查起来最费时。
  const webServer = ctx.webServer

  const rpID = config.rpID ?? 'localhost'
  const origin = config.origin ?? 'http://localhost:8625'
  // ## hostId 从凭据库来（2026-12-03）
  //
  // 原来这里是 `config.hostId ?? 'dev-host'` —— **一个占位默认值**，
  // 而它会被写进钥匙的 userName，也就是**身份**。
  //
  // 现在：首次启动随机生成一次、持久化。见 HostCredentialStore.getHostId()。
  // 显式配置仍然优先（迁移或特殊部署需要时）。
  const storePath = config.storePath ?? './data/passkey-credentials.json'
  // **先建凭据库，再取 hostId** —— 它从里面读。
  // 顺序反了是 `Cannot access 'credentials' before initialization`，
  // 而那个错误由 dsh 的 loader 记在日志里，**插件整块不加载**，
  // 表现是「页面 404」——看起来像路由问题。
  const credentials = new HostCredentialStore(storePath)
  const hostId = config.hostId ?? credentials.getHostId()
  const activeCredentials = new ActiveCredentials()
  const passkey = new PasskeyService({ rpID, origin, rpName: config.rpName ?? 'DSH Remote' })
  const sessions = new BindingSessions()
  const bindApi = new BindApi({
    sessions,
    passkey,
    credentials,
    hostId,
    // **不再有写死的默认中继**（2026-12-01）：
    // 用户设过中继就用那个；没设就是 SERVER_NOT_SET —— 明确失败，
    // 而不是静默跳到一台写死的机器上。
    bindBaseUrl: config.bindBaseUrl,
    returnUrlAllowlist: config.returnUrlAllowlist ?? [],
  })
  const admin = new AdminApi({ credentials, activeCredentials, bindApi, passkey, hostId })

  // ## 给人看的主机名（2026-12-05 她定的）
  //
  // 它进钥匙的「表示名」—— 人要在钥匙管理器里认出这是哪台机器。
  // 而中继域名不用放进来：RP ID 那一行浏览器本来就会显示。
  //
  // 取不到系统主机名时留空，面板那边会退回「这台机器」。
  const hostName = config.hostName ?? hostnameOf()

  const deps = { passkey, credentials, activeCredentials, sessions, bindApi, admin, hostId, hostName }

  // 管理路由：**要求已登录**。它是动钥匙的地方，不该匿名可达。
  // **面板页本身匿名可达**（2026-11-28 实机踩到）。
  //
  // 它只是一张 HTML，里面没有秘密数据 —— 列表由页面自己再发请求拿。
  // 而建它在 required 下会坏掉一件真事：绑定页做完 WebAuthn 之后
  // 从 `dsh.g41.moe` 跳回来，浏览器**不会**带着 harukax.lan 的 cookie
  // （跨站跳转 + SameSite），于是面板直接 `unauthorized` ——
  // 而那时 attestation 已经拿到，结果就这么丢了。
  //
  // **只放开这一个路径**，其余管理动作仍然要登录。
  const disposePanel = webServer.register({
    kind: 'exact',
    path: '/api/webauthn/panel',
    auth: 'anonymous',
    handler: (req, res) => handle(req, res, deps),
  })

  const disposeAdmin = webServer.register({
    kind: 'prefix',
    path: '/api/webauthn',
    auth: 'required',
    handler: (req, res) => handle(req, res, deps),
  })

  // 首次绑定：匿名可达，但 handler 内部判回环（见 handler.js 的 requireLoopback）。
  const disposeBind = webServer.register({
    kind: 'prefix',
    path: '/api/webauthn/bind',
    auth: 'anonymous',
    handler: (req, res) => handle(req, res, deps, { allowAnonymous: true }),
  })

  // ── 自拨号：把 Web UI 经由中继露出去 ──────────────────────────
  //
  // **凭据不全就安静地不拨**（那只是「还没绑定」，不是错误）。
  // 中继地址与设备 token 都从凭据库里读 —— 也就是面板上填的那份。
  //
  // 而 `targetUrl` 是**本地 dsh**：拨号之后浏览器的请求会落到它上面。
  const dialer = new HostDialer({
    readCredentials: () => {
      const server = credentials.getServer()
      const device = credentials.getDeviceToken?.()
      if (server === undefined || server === null) return undefined
      if (typeof device !== 'string' || device === '') return undefined
      // setServer 存的是对象（带 savedAt）；中继地址在里面叫 url。
      const serverUrl = typeof server === 'string' ? server : server.url
      if (typeof serverUrl !== 'string' || serverUrl === '') return undefined
      return { hostId, serverUrl, deviceToken: device }
    },
    // 拨号之后请求转到本地 dsh。`origin` 就是它的地址（rpID 校验用的那个）。
    targetUrl: config.localDshUrl ?? origin,
    log: (message, detail) => console.error(`[passkey] ${message}`, detail ?? ''),
    loadConnection: () => import('./vendor/hostc/dist/index.js'),
  })
  // **不启动任何循环**：隧道只在有人要连时才建（2026-11-29 她纠正）。
  //
  // 而「有人要连」这件事由中继通过 19 帧那条长连接的 `connect.incoming`
  // 告诉 host —— 那条连接由 connector 维护（还没接进插件，见 TODO）。

  ctx.effect?.(() => () => {
    disposePanel?.()
    disposeAdmin?.()
    disposeBind?.()
    // 把还开着的响应收干净 —— 卸载时挂着一条连接会让 dsh 关不掉。
    whenFinished()
    // 把按需建立的隧道都拆掉。
    void dialer.stop()
  })
}
