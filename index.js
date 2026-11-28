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
import { HostCredentialStore } from './src/host-credentials.js'
import { ActiveCredentials } from './src/account-tokens.js'
import { BindingSessions } from './src/binding-sessions.js'
import { BindApi } from './src/bind-api.js'
import { AdminApi } from './src/admin-api.js'
import { PasskeyService } from './src/passkey.js'
import { handle, whenFinished } from './src/handler.js'

export const name = 'passkey'

// **必须是 required，不是 optional**（2026-11-28 实机踩到）。
//
// 写成 `optional: ['webServer']` 时插件状态停在
//   `pending (waiting for service: optional)`
// 而 `apply` 里 `ctx.get('webServer', false)` 拿到 undefined，直接 return ——
// **界面显示「已加载」，路由却一条都没挂**，没有任何报错。
//
// `required` 让 Cordis 等到 webServer 真的出现再调 apply。
export const inject = {
  required: ['webServer'],
}

export function apply(ctx, config = {}) {
  // required 之后这里一定能拿到；拿不到说明约定被破坏，**该炸就炸**。
  // 静默 return 的代价是「界面显示已加载、路由一条没挂」，而那种状态查起来最费时。
  const webServer = ctx.webServer

  const rpID = config.rpID ?? 'localhost'
  const origin = config.origin ?? 'http://localhost:8625'
  const hostId = config.hostId ?? 'dev-host'
  const storePath = config.storePath ?? './data/passkey-credentials.json'

  const credentials = new HostCredentialStore(storePath)
  const activeCredentials = new ActiveCredentials()
  const passkey = new PasskeyService({ rpID, origin, rpName: config.rpName ?? 'DSH Remote' })
  const sessions = new BindingSessions()
  const bindApi = new BindApi({
    sessions,
    passkey,
    credentials,
    hostId,
    bindBaseUrl: config.bindBaseUrl ?? 'https://dsh.g41.moe/passkey/bind',
    returnUrlAllowlist: config.returnUrlAllowlist ?? [],
  })
  const admin = new AdminApi({ credentials, activeCredentials, bindApi, hostId })

  const deps = { passkey, credentials, activeCredentials, sessions, bindApi, admin, hostId }

  // 管理路由：**要求已登录**。它是动钥匙的地方，不该匿名可达。
  const disposeAdmin = webServer.register({
    kind: 'prefix',
    path: '/api/passkey',
    auth: 'required',
    handler: (req, res) => handle(req, res, deps),
  })

  // 首次绑定：匿名可达，但 handler 内部判回环（见 handler.js 的 requireLoopback）。
  const disposeBind = webServer.register({
    kind: 'prefix',
    path: '/api/passkey-bind',
    auth: 'anonymous',
    handler: (req, res) => handle(req, res, deps, { allowAnonymous: true }),
  })

  ctx.effect?.(() => () => {
    disposeAdmin?.()
    disposeBind?.()
    // 把还开着的响应收干净 —— 卸载时挂着一条连接会让 dsh 关不掉。
    whenFinished()
  })
}
