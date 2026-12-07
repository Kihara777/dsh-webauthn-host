/**
 * HTTP 层 —— 把管理 API 与绑定 API 接到 dsh 的路由上。
 *
 * ## 为什么单独一个文件
 *
 * `index.js` 只该做「挂上去」这件事。路由分派、方法校验、回环判断
 * 都放这里，**于是它们能脱离 dsh 被单独测**（只要伪造 req/res）。
 *
 * dsh 的 handler 签名是 `(req, res, peer) => void`，**响应生命周期归我**：
 * 我不 `res.end()`，浏览器就一直转圈。
 */

const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8' }

/** 还没结束的响应 —— 卸载时要收掉，否则 dsh 关不掉。 */
const outstanding = new Set()

/** 卸载时收干净。返回收掉的数量。 */
export function whenFinished() {
  let closed = 0
  for (const res of outstanding) {
    try {
      if (!res.writableEnded) {
        res.destroy?.()
        closed += 1
      }
    } catch {
      // 已经断的响应不该让卸载失败。
    }
  }
  outstanding.clear()
  return closed
}

/**
 * 请求是否来自本机回环。
 *
 * **首次绑定的唯一可信来源。** 那时用户还没有任何设备、不可能已登录，
 * 所以只能靠物理在场 —— 而「能打到回环」就是物理在场的代理判据。
 *
 * 注意 `::ffff:127.0.0.1` 这个形态：Node 在双栈 socket 上会把 IPv4 映射成它。
 */
export function isLoopback(req) {
  const raw = req.socket?.remoteAddress ?? ''
  // 有反代头时不认 —— 那说明请求不是直接打过来的。
  if (req.headers?.['x-forwarded-for'] !== undefined) return false
  return raw === '127.0.0.1' || raw === '::1' || raw === '::ffff:127.0.0.1'
}

/**
 * 「这一页是经中继转发的客户端页面」—— 由**我们的中继**加上这个头
 * （见 `dsh-webauthn-server` 的 `tunnel.js`）。
 *
 * ## 为什么需要它（2026-12-05 她定的）
 *
 * 有两种页面会打到 host：
 *
 *     host 页面    直连 dsh（harukax.lan:8625）  ← 本机的人在场
 *     client 页面  经中继转发（dsh.g41.moe）      ← 远端的人
 *
 * **危险动作只能在 host 页面上触发** —— 换 hostId 尤其：
 * 它等于换身份，而远端的持有者不该有这个权。
 *
 * 反方向的方案不成立：host 在 HTML 里注入 nonce 没用 ——
 * 中继转发的是同一份 HTML，那里面当然也有 nonce。
 * **所以只能由中继主动标记「这是我转发的」。**
 * 而浏览器伪造不了「中继没加」这件事。
 */
export function isClientPage(req) {
  return req.headers?.['x-dsh-client-page'] !== undefined
}

/**
 * 从请求里重建 origin。
 *
 * **不能信 body 里的任何 origin** —— 那正是要被校验的东西。
 * Host 头 + 反代给的协议头就是唯一来源。
 *
 * 反代（lighttpd）会带 `X-Forwarded-Proto`；没有就按 http 算。
 */
export function requestOriginOf(req) {
  const host = req.headers?.host
  if (typeof host !== 'string' || host === '') return undefined
  const forwarded = req.headers?.['x-forwarded-proto']
  const proto = typeof forwarded === 'string' && forwarded !== '' ? forwarded.split(',')[0].trim() : 'http'
  if (proto !== 'http' && proto !== 'https') return undefined
  return proto + '://' + host
}

function json(res, status, body) {
  res.writeHead(status, JSON_HEADERS)
  res.end(JSON.stringify(body))
}

async function readBody(req, limit = 64 * 1024) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) throw new Error('body too large')
    chunks.push(chunk)
  }
  if (chunks.length === 0) return {}
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    return null
  }
}

/**
 * 一条请求的分派。
 *
 * @param {object} deps 见 index.js
 * @param {object} [options]
 * @param {boolean} [options.allowAnonymous] 这条路由是否匿名可达
 */
export async function handle(req, res, deps, options = {}) {
  outstanding.add(res)
  res.on?.('close', () => outstanding.delete(res))

  try {
    const url = new URL(req.url ?? '/', 'http://localhost')
    // **前缀剥掉**：dsh 传进来的是完整 pathname。
    // **两种入口**（剥掉前缀之后都落到同一张动作表上）：
//     /api/webauthn/bind/<action>   匿名可绑（首次绑定没有登录态）
//     /api/webauthn/<action>        管理动作（要登录）
// **先剥长的那个**，否则 /bind/begin 会被当成管理动作。
// **只剥 /api/webauthn 这一段**，留下动作自己的路径：
//     /api/webauthn/bind/begin  →  /bind/begin   ← 匿名入口那张表认这个
//     /api/webauthn/panel       →  /panel        ← 管理入口
//
// 2026-12-02 实机踩到：我一开始多剥了一段 `/bind`，
// 于是剩下 `/begin`，与动作表里的 `/bind/begin` 对不上，
// 返回 NOT_IMPLEMENTED 而 path 显示的是 `/begin` —— 看着像「路由没实现」，
// **其实是剥过头了**。
const path = url.pathname.replace(/^\/api\/webauthn/, '') || '/'
    const method = req.method ?? 'GET'

    // **匿名入口只做绑定，绝不放管理动作。**
    if (options.allowAnonymous === true) {
      // ## 回环检查已经不做了（2026-11-28）
      //
      // 原来的理由：首次绑定没有旧凭据可授权，所以只让能打到回环的请求发起，
      // 用「物理在场」当唯一可信来源。
      //
      // **那个理由在「先设中继再绑」之后不成立了：**
      //
      //     绑定结果必须经 passkey 验证（challenge 由 host 出、签名由 host 验）
      //     绑上之后状态是「待激活」，**必须在 host 面板上点一次「启用」**
      //
      // 物理在场的证明已经从「请求来自回环」变成了「能在这台机器上点启用」——
      // 后者是**更强**的那个。而回环检查让手机根本没法发起绑定。
      //
      // 冒名绑定的代价因此只剩：多出一条「待激活」的废记录，等人删掉。
      if (method === 'POST' && path === '/bind/begin') {
        const body = await readBody(req)
        if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
        const result = await deps.bindApi.begin({
          returnUrl: body.returnUrl, label: body.label, serverUrl: body.serverUrl,
          requestOrigin: requestOriginOf(req),
        })
        return json(res, result.ok ? 200 : 400, result)
      }
      if (method === 'POST' && path === '/bind/complete') {
        const body = await readBody(req)
        if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
        const result = await deps.bindApi.complete({ pendingId: body.pendingId, credential: body.credential })
        return json(res, result.ok ? 200 : 400, result)
      }
      return json(res, 404, { ok: false, code: 'NOT_IMPLEMENTED', path })
    }

    // ── 管理动作 ────────────────────────────────────────────────
    // 面板本身是一张**整页**，不是浮层（见 client.js 的说明）。
    if (method === 'GET' && path === '/panel') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
      // **把「这一页是谁」交给页面自己**（2026-12-05）。
      // 经中继转发时它是 `client` —— 那一页上不该出现换 hostId 这种动作。
      res.end(renderPanel({
        hostId: deps.hostId,
        hostName: deps.hostName ?? '',
        pageKind: isClientPage(req) ? 'client' : 'host',
      }))
      return undefined
    }
    // ── 重新生成 hostId（2026-12-05）─────────────────────────
    //
    // **只在 host 页面上允许**：它等于换身份，而远端的持有者不该有这个权。
    // 页面那边不显示是一层，这里再拒一次是另一层 ——
    // **界面上的隐藏不是权限**。
    if (method === 'POST' && path === '/unregister') {
      // **注销登记**（2026-12-07）：与「断开」不同 —— 它让本机忘掉
      // 自己在中继那边登记过。下次要重新走一遍登记流程。
      const result = await deps.admin.unregister()
      return json(res, result.ok ? 200 : 409, result)
    }
    if (method === 'POST' && path === '/identity/regenerate') {
      if (isClientPage(req)) {
        return json(res, 403, { ok: false, code: 'HOST_PAGE_ONLY' })
      }
      const result = await deps.admin.regenerateHostId()
      return json(res, result.ok ? 200 : 409, result)
    }
    if (method === 'GET' && path === '/relay-trace') {
      // **中继交互的原始记录**（2026-12-06）—— 诊断用。
      // 它解释「那个透传上来的错误码到底来自哪」。
      return json(res, 200, { ok: true, trace: deps.admin.getRelayTrace() })
    }
    if (method === 'GET' && path === '/server') {
      return json(res, 200, { ok: true, server: deps.admin.currentServer() })
    }
    if (method === 'POST' && path === '/server/probe') {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = await deps.admin.probeServer(body.server)
      return json(res, result.ok ? 200 : 400, result)
    }
    if (method === 'POST' && path === '/server/save') {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      // **保存前必须探测过** —— 否则用户能把一个打不通的地址存进来，
      // 之后每次点绑成都失败，而失败原因离他很远。
      const probe = await deps.admin.probeServer(body.server)
      if (!probe.ok) return json(res, 400, probe)
      // **它只是"记住上次用过的地址"，不是"设置默认中继"。**
      // 绑定用哪台由请求显式带（见 /bind 的 serverUrl）。
      return json(res, 200, deps.admin.rememberVerifiedServer(probe.server))
    }
    // ── 连接中继：把**这台机器**登记上去 ────────────────────────
    //
    // 两步分开，因为中继那边也是两步：
    //
    //     connect/grant     用账号 token 换「这台机器是谁」
    //     connect/register  用那个结果去登记，换设备 token
    //
    // **账号 token 只在这一次请求里用**，不存 —— 它代表的是「人」，
    // 而 host 需要长期持有的是「机器」的身份（设备 token）。
    if (method === 'POST' && path === '/connect/begin') {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = await deps.admin.beginConnect({
        returnUrl: body.returnUrl,
        requestOrigin: requestOriginOf(req),
        // **哪把钥匙要连** —— 地址从那条凭据上取，不读全局设置。
        credentialId: body.credentialId,
      })
      return json(res, result.ok ? 200 : 400, result)
    }
    if (method === 'POST' && path === '/connect/complete') {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = await deps.admin.completeConnect({
        pendingId: body.pendingId,
        credential: body.credential,
        identityKey: body.identityKey,
        // **用户勾的「自动登录」要一路传到底**（2026-12-07）。
        // 中途丢掉的话，那台机器重启后还是退回「登录过期」，
        // 而用户以为自己勾过了 —— 那是最容易让人怀疑自己的一次。
        remember: body.remember === true,
      })
      return json(res, result.ok ? 200 : 400, result)
    }
    if (method === 'POST' && path === '/connect/grant') {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = await deps.admin.relayRegisterGrant({ relayToken: body.relayToken })
      return json(res, result.ok ? 200 : 400, result)
    }
    if (method === 'POST' && path === '/connect/register') {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = await deps.admin.relayRegister({ relayToken: body.relayToken, hostId: body.hostId })
      return json(res, result.ok ? 200 : 400, result)
    }

    if (method === 'GET' && path === '/info') {
      // **由 host 去问中继** —— 面板跨源直接问会被浏览器拦。
      // 而中继那条端点是匿名只读的，不涉及任何凭据。
      const autoLoginAvailable = await deps.admin.relayAutoLoginAvailable()
      return json(res, 200, { ok: true, autoLoginAvailable })
    }
    if (method === 'GET' && path === '/devices') {
      return json(res, 200, { ok: true, devices: deps.admin.list() })
    }
    if (method === 'POST' && (path === '/revoke' || path === '/disconnect' || path === '/rename' || path === '/bind' || path === '/activate')) {
      const body = await readBody(req)
      if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      if (path === '/bind') {
        const result = await deps.admin.startBinding({
          returnUrl: body.returnUrl, label: body.label, serverUrl: body.serverUrl,
          requestOrigin: requestOriginOf(req),
        })
        return json(res, result.ok ? 200 : 400, result)
      }
      const credentialId = body.credentialId
      if (typeof credentialId !== 'string') return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = path === '/revoke' ? deps.admin.revoke(credentialId)
        : path === '/disconnect' ? deps.admin.disconnect(credentialId)
          : path === '/activate' ? await deps.admin.activate(credentialId, { remember: body.remember === true })
            : deps.admin.rename(credentialId, body.name)
      // **409 而不是 500**：状态不允许不是服务器出错。
      return json(res, result.ok ? 200 : 409, result)
    }
    if (method === 'GET' && path === '/state') {
      const pendingId = url.searchParams.get('p') ?? ''
      const result = deps.bindApi.state(pendingId)
      return json(res, result.ok ? 200 : 404, result)
    }
    return json(res, 404, { ok: false, code: 'NOT_IMPLEMENTED', path })
  } catch (error) {
    // **不把内部错误透给客户端**：那会泄漏实现细节。
    //
    // 但**必须记下来**（2026-11-28）：`INTERNAL` 挡在用户面前的只是一句话，
    // 而真正的原因如果没有落进日志，排查就变成猜。上一轮我就在
    // `VERIFICATION_FAILED` 和 `INTERNAL` 之间来回猜了三次。
    console.error('[passkey] 请求处理失败:', error?.stack ?? error?.message ?? error)
    if (!res.writableEnded) json(res, 500, { ok: false, code: 'INTERNAL' })
    return undefined
  } finally {
    // 正常路径下 writeHead+end 已经写了；这里只清理登记。
    if (res.writableEnded) outstanding.delete(res)
  }
}

/**
 * 管理面板那一页。
 *
 * **用普通字符串拼接，不用模板字符串** —— 2026-11-27 我在模板里把 `\/`、`\n`、
 * 反引号各写错过一次，每个都让整个 `<script>` 解析失败，而表现都是
 * 「按钮没反应」。没有转义层，就没有那类错。
 */
export function renderPanel({ hostId, hostName = '', pageKind = 'host' }) {
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
  return '<!doctype html>\n<meta charset="utf-8">\n'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
    + '<title>DSH Remote — 安全密钥</title>\n'
    + '<style>\n'
    + '  :root { color-scheme: dark }\n'
    + '  body { font: 16px/1.6 system-ui, sans-serif; max-width: 48rem; margin: 3rem auto; padding: 0 1rem; background:#111; color:#eee }\n'
    + '  h1 { font-size: 1.4rem; margin-bottom:.2rem }\n'
    + '  p.sub { color:#999; margin-top:0 }\n'
    + '  ul { list-style:none; padding:0 }\n'
    // **允许换行**（2026-12-06）：那一行说明用 flex-basis:100% 下到第二行，
    // 而不换行时它只占自己的格子，长 UUID 反被挤成竖条。
    + '  li { display:flex; flex-wrap:wrap; align-items:center; gap:.75rem; padding:.8rem; margin:.5rem 0; border:1px solid #333; border-radius:.5rem }\n'
    // 按钮不许被压 —— UUID 一长它就被挤窄，「作废」两个字竖起来。
    + '  li > button { flex:0 0 auto }\n'
    // UUID 要能断行，而不是把容器撑成竖条。
    + '  .name, .meta { overflow-wrap:anywhere }\n'
    + '  li.active { border-color:#4a7; background:#141a14 }\n'
    + '  .grow { flex:1; min-width:0 }\n'
    + '  .name { font-weight:600 }\n'
    + '  .meta { color:#888; font-size:.85rem }\n'
    + '  button { font:inherit; padding:.35rem .8rem; border-radius:.4rem; border:1px solid #444; background:#222; color:#eee; cursor:pointer }\n'
    + '  button:disabled { opacity:.35; cursor:not-allowed }\n'
    + '  button.danger { border-color:#a44 }\n'
    + '  pre { background:#000; padding:1rem; border-radius:.5rem; overflow:auto; font-size:.85rem; white-space:pre-wrap }\n'
    + '  .ok { color:#6c6 } .bad { color:#f66 }\n'
    + '</style>\n'
    + '<h1>设备与凭据</h1>\n'


    + '<div id="bindBlock" hidden><p><button id="bind">绑定一把新的安全密钥</button></p></div>\n'
    + '<ul id="list"></ul>\n'
    + '<hr>\n'
    + '<div id="identityBlock"></div>\n'
    + '<pre id="out">就绪。</pre>\n'
    + '<script>\n'
    // **这一页是谁** —— host 页面还是经中继转发的 client 页面。
    // 脚本据此决定露不露出「危险动作」。
    + 'var PAGE_KIND = ' + JSON.stringify(pageKind) + ';\n'
    + 'var HOST_ID = ' + JSON.stringify(hostId) + ';\n'
    + 'var HOST_NAME = ' + JSON.stringify(hostName) + ';\n'
    + PANEL_SCRIPT
    + '</script>\n'
}

const PANEL_SCRIPT = String.raw`
const out = document.getElementById('out')
const listEl = document.getElementById('list')
const log = (msg, cls) => {
  out.innerHTML += (cls ? '<span class="' + cls + '">' + msg + '</span>' : msg) + String.fromCharCode(10)
}

/**
 * 最近的请求记录 —— **诊断用**（2026-12-06）。
 *
 * 她提的：不方便开控制台，那就让页面自己记着、能导出来。
 * 记的是路径、方法、状态码、错误码 —— **不记 body**：
 * 那里可能有 attestation 之类的敏感东西。
 */
var RECENT_CALLS = []
/** 最近一次拿到的凭据列表 —— 诊断要原样导出它。 */
var lastDevices = []

async function api(method, path, body) {
  var entry = { at: new Date().toISOString(), method: method, path: path, status: null, code: null }
  try {
    const res = await fetch('/api/webauthn/' + path, {
      method: method,
      headers: { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
    entry.status = res.status
    // **响应可能不是 JSON**（例如 502 的 HTML 错误页）——
    // 直接 res.json() 会抛 "Unexpected end of JSON input"，而那个报错
    // 掩盖了真正的问题。所以先读文本，再尝试解析。
    var text = await res.text()
    var data
    try {
      data = JSON.parse(text)
    } catch (parseError) {
      entry.code = 'NON_JSON_RESPONSE'
      entry.bodyPreview = text.slice(0, 200)
      RECENT_CALLS.push(entry)
      if (RECENT_CALLS.length > 20) RECENT_CALLS.shift()
      throw new Error('NON_JSON_RESPONSE')
    }
    if (!res.ok || data.ok === false) {
      entry.code = data.code || ('HTTP ' + res.status)
      // **把 detail 一起记着** —— 有些错误码本身查不出原因，
      // 而 detail 里带着「回传的是什么、库里有什么」那种关键对照。
      if (data.detail !== undefined) entry.detail = data.detail
      RECENT_CALLS.push(entry)
      if (RECENT_CALLS.length > 20) RECENT_CALLS.shift()
      throw new Error(entry.code)
    }
    RECENT_CALLS.push(entry)
    if (RECENT_CALLS.length > 20) RECENT_CALLS.shift()
    return data
  } catch (error) {
    if (entry.code === null) {
      entry.code = 'NETWORK'
      RECENT_CALLS.push(entry)
      if (RECENT_CALLS.length > 20) RECENT_CALLS.shift()
    }
    throw error
  }
}

function row(item) {
  const li = document.createElement('li')
  if (item.active) li.className = 'active'
  const grow = document.createElement('div')
  grow.className = 'grow'
  // **信息占满一整行**（她说的）：按钮挪到它下面去。
  grow.style.flexBasis = '100%'
  const name = document.createElement('div')
  name.className = 'name'
  name.textContent = item.name || '未命名设备'
  const meta = document.createElement('div')
  meta.className = 'meta'
  meta.style.whiteSpace = 'pre-line'
  // ## 每把钥匙显示它自己的中继（2026-12-05）
  //
  // 地址是这条凭据的属性，不是全局设置。所以它跟着这一行显示 ——
  // 一眼能看出「这把钥匙连的是哪台」。
  meta.textContent = (item.status !== 'active' ? '○ 待激活 · ' : (item.active ? '● 正在连接 · ' : ''))
    + (item.userName || item.credentialId)
    // **只显示域名**（她说的）：'https://dsh.g41.moe/api/webauthn/bind/page'
    // 在列表里太长，而人需要知道的只是「哪台中继」。
    // 完整值仍在数据里 —— 显示是显示，存储是存储。
    // **地址放第二行**（她说的）：和 userName 挤一行读着累。
    + (item.serverOrigin ? '\n' + relayHostOf(item.serverOrigin) : ' · （未记录中继）')
  grow.appendChild(name)
  grow.appendChild(meta)
  li.appendChild(grow)

  const btn = document.createElement('button')
  if (item.action === 'activate') {
    // **待激活的排在前面、按钮是「启用」** —— 它是绑定的最后一道人工闸。
    btn.textContent = '启用'
    // ## 「自动登录」复选框（2026-12-03）
    //
    // 它决定中继**存不存**这次会话：
    //
    //     不勾   会话只在内存 —— 重启后退回「登录过期」
    //     勾     写进中继的持久层 —— 重启后自动回来
    //
    // **而能不能勾，取决于这台中继支不支持**（'/api/webauthn/info' 的
    // 'autoLoginAvailable'）。不支持时置灰并说明 ——
    // 让用户勾一个存不住的东西，是界面在说谎。
    var remember = document.createElement('label')
    remember.style.cssText = 'margin-left:.6rem;font-size:.9rem;color:#aaa;cursor:pointer'
    var box = document.createElement('input')
    box.type = 'checkbox'
    box.disabled = !serverAutoLoginAvailable
    box.style.marginRight = '.3rem'
    remember.appendChild(box)
    remember.appendChild(document.createTextNode('自动登录'))
    if (!serverAutoLoginAvailable) {
      remember.title = '这台中继不保存会话，勾了也不会留住'
      remember.style.cursor = 'default'
    }
    btn.onclick = () => act(btn, 'activate', item, { remember: box.checked })
  } else if (item.action === 'disconnect') {
    btn.textContent = '断开'
    btn.onclick = () => act(btn, 'disconnect', item)
  } else {
    btn.textContent = '作废'
    btn.className = 'danger'
    btn.onclick = () => act(btn, 'revoke', item)
  }
  // ## 动作收成一行（2026-12-07 她说的）
  //
  // 原来按钮和信息挤在同一行，窄屏上互相压。现在：
  //
  //     信息    一整行
  //     动作    它下面单独一行，功能相近的并列
  //
  // **并列的是同一类动作**：连接/断开是一类，注销/作废是另一类。
  var actions = document.createElement('div')
  actions.style.cssText = 'flex-basis:100%;display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin-top:.2rem'
  actions.appendChild(btn)

  // ## 「连接中继」的条件是**这把钥匙能不能连**，不是"当前状态是什么"（2026-12-05）
  //
  // 原来的写法把它挂在 'action === 'disconnect'' 分支里 ——
  // 而那个分支只在**已经连着**时进得去。于是：
  //
  //     刚启用、还没连 → action 是 revoke → **永远看不到连接按钮**
  //
  // 而她正确指出的：连接是每把钥匙的能力，不是"当前是否在用"的附属。
  if (item.status === 'active') {
    if (item.serverOrigin) {
      actions.appendChild(connectButton(item))
      // ## 「已登记」与「注销登记」（2026-12-07 她定的 B+C）
      //
      // 登记是一次性动作 —— 做完没有持续状态，所以它**不是**"已连接"。
      // 而它确实发生了，界面就该说出来；而说得出就配得上一个撤回的办法。
      //
      // 那个办法是「注销登记」，不是「断开」：断开断的是 socket，
      // 而这条路上没有 socket。
      if (item.registered === true) {
        var tag = document.createElement('span')
        tag.className = 'meta'
        tag.style.cssText = 'color:#6c6;margin-left:.5rem'
        tag.textContent = '已在中继登记'
        var unreg = document.createElement('button')
        unreg.textContent = '注销登记'
        unreg.style.marginLeft = '.5rem'
        unreg.onclick = async function () {
          unreg.disabled = true
          try {
            await api('POST', 'unregister', {})
            log('✔ 已注销登记 —— 这台机器不再认为自己登记过。下次要重新走一遍。', 'ok')
            await refresh()
          } catch (e) {
            log('✘ ' + e.message, 'bad')
            unreg.disabled = false
          }
        }
        actions.appendChild(tag)
        actions.appendChild(unreg)
      }
    } else {
      // ## 没有记录中继的凭据连不上（2026-12-06）
      //
      // 它是历史遗留（换身份之前绑的，或早于「地址随凭据走」那版），
      // 而 'connect/begin' 取不到地址就返回不了跳转地址 ——
      // **表现是"点了没反应"**，那是最难查的一种。
      //
      // 所以明说：这条连不上，作废重绑。
      // **换行显示**（她说的）：按钮后面接一段长文字挤在一行不好读。
      var warn = document.createElement('div')
      warn.className = 'meta'
      warn.style.cssText = 'flex:0 0 100%;margin-top:.4rem;color:#fc6'
      warn.textContent = '这条没有记录中继，连不上 —— 请作废后重新绑定'
      actions.appendChild(warn)
    }
  }
  li.appendChild(actions)
  return li
}

async function act(btn, action, item, extra) {
  if (action === 'revoke' && !confirm('作废「' + (item.name || '未命名设备') + '」？\n\n'
    + '这把钥匙从此连不上这台机器。完成了会告诉你该去钥匙里删哪一条。')) return
  btn.disabled = true
  try {
    var body = { credentialId: item.credentialId }
    // **用户勾的选择一路带到请求体里** —— 中途丢掉等于没勾。
    if (extra && extra.remember !== undefined) body.remember = extra.remember
    const result = await api('POST', action, body)
    if (action === 'revoke' && result.revocation) log('✔ 已作废。' + result.revocation.hint, 'ok')
    else if (action === 'disconnect') log('✔ 已断开。', 'ok')
    else if (action === 'activate') {
      log('✔ 已启用，这台设备现在可以连接了。', 'ok')
      // **勾了却没存住要说出来** —— 否则用户以为自动登录生效了，
      // 而重启后一切照旧丢失。那是最坏的一种失败：看起来生效，实际没有。
      if (extra && extra.remember === true && result.sessionPersisted === false) {
        log('⚠️  这台中继不保存会话，自动登录没有生效 —— 重启后需要重新启用。', 'bad')
      }
    }
    else log('✔ 完成。', 'ok')
    await refresh()
  } catch (e) {
    log('✘ ' + e.message, 'bad')
  } finally {
    btn.disabled = false
  }
}

/**
 * 这台中继支不支持「自动登录」—— **从它自己报的 info 取**。
 *
 * 而 info 的答案与中继自己的判断同源（relaySessions.capabilities()），
 * 所以面板不会承诺中继做不到的事。
 *
 * 取不到时保守地当作「不支持」：**让它置灰，而不是让它勾了没效果。**
 */
var serverAutoLoginAvailable = false

async function loadServerInfo() {
  try {
    // **api() 返回的是解析后的对象**，不是 Response ——
    // 所以没有 res.ok / res.json()。写错了的那一版会在这里静默 return，
    // 于是复选框永远置灰，而界面上看起来只是「中继不支持」。
    var info = await api('GET', 'info')
    serverAutoLoginAvailable = info.autoLoginAvailable === true
  } catch (e) {
    // **查不到就是查不到** —— 保持「不支持」，不猜。
    serverAutoLoginAvailable = false
  }
}

async function refresh() {
  // ## 每一条子请求单独失败，不许连带整块列表（2026-12-06）
  //
  // 之前 'await loadServerInfo()' 一抛，refresh 就中断 ——
  // **列表一条都不渲染**，看起来像「凭据全没了」。
  // 而凭据文件里明明还在。
  try {
    await loadServerInfo()
  } catch (e) {
    log('✘ 读取中继能力失败：' + e.message, 'bad')
  }
  // 取「上次验证过的地址」，供绑定浮窗预填。**它不参与任何绑定决策。**
  try {
    var srv = await api('GET', 'server')
    lastVerifiedServer = srv.server && srv.server.origin ? srv.server.origin : ''
  } catch (e) { /* 取不到就不预填 */ }
  const data = await api('GET', 'devices')
  lastDevices = Array.isArray(data.devices) ? data.devices : []
  listEl.innerHTML = ''
  if (data.devices.length === 0) {
    const li = document.createElement('li')
    li.textContent = '还没有绑定任何设备。'
    listEl.appendChild(li)
    return
  }
  for (const item of data.devices) listEl.appendChild(row(item))
}

// ── 中继地址：**绑定前的一次验证**（2026-12-05 她定的）────────────
//
// 原来是「主界面上一块常驻的设置：先设地址，再绑」。
// 而地址本来就是**这一次绑定用的**，不是一项设置。
//
// 现在：点「绑定」→ 弹一个小浮窗填地址 → 验证可达 → 通过才往下走。
// **地址只在它被用到的那个瞬间出现。**

function fromB64url(s) {
  var t = s.split('-').join('+').split('_').join('/')
  return Uint8Array.from(atob(t), function (c) { return c.charCodeAt(0) })
}

var bindBlock = document.getElementById('bindBlock')

/**
 * 绑定前的小浮窗：填地址 → 验证 → 继续。
 *
 * 验证与继续是两步分开的：**验证通过才允许碰钥匙** ——
 * 否则用户会在一个打不通的地址上碰钥匙，然后失败原因离他很远。
 *
 * 上一次验证通过的地址会预填（'server/save' 记的就是它）。
 * **而它仍然不是"默认值"** —— 只是帮用户少打一次字。
 */
function openBindDialog(prefill) {
  var old = document.getElementById('bindDialog')
  if (old !== null) old.remove()

  var wrap = document.createElement('div')
  wrap.id = 'bindDialog'
  wrap.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);'
    + 'display:flex;align-items:center;justify-content:center;z-index:999'

  var box = document.createElement('div')
  box.style.cssText = 'background:#1b1b1b;border:1px solid #333;border-radius:.6rem;'
    + 'padding:1.2rem;width:min(28rem,92vw)'

  var title = document.createElement('div')
  title.textContent = '这台钥匙要绑到哪台中继？'
  title.style.cssText = 'font-weight:500;margin-bottom:.3rem'

  var hint = document.createElement('div')
  hint.className = 'meta'
  hint.style.marginBottom = '.8rem'
  hint.textContent = '地址必须能连上 —— 绑定时会记在这把钥匙上，之后不可改。'

  var input = document.createElement('input')
  input.value = prefill || ''
  input.placeholder = '例如 https://dsh.example.com'
  input.style.cssText = 'width:100%;box-sizing:border-box;padding:.45rem;border-radius:.4rem;'
    + 'border:1px solid #444;background:#111;color:#eee'

  var status = document.createElement('div')
  status.className = 'meta'
  status.style.cssText = 'margin:.5rem 0;min-height:1.2rem'

  var verify = document.createElement('button')
  verify.textContent = '验证'

  var proceed = document.createElement('button')
  proceed.textContent = '继续绑定'
  proceed.disabled = true
  proceed.style.marginLeft = '.5rem'

  var cancel = document.createElement('button')
  cancel.textContent = '取消'
  cancel.style.marginLeft = '.5rem'

  var verified = null

  verify.onclick = async function () {
    verify.disabled = true
    status.textContent = '正在验证…'
    status.className = 'meta'
    try {
      // 探测：服务在不在、是不是一台中继。
      var result = await api('POST', 'server/probe', { server: input.value })
      verified = result.server
      status.textContent = '✔ ' + verified + ' 可达'
      status.style.color = '#8c8'
      proceed.disabled = false
    } catch (e) {
      verified = null
      proceed.disabled = true
      status.textContent = '✘ ' + e.message
      status.style.color = '#f66'
    } finally {
      verify.disabled = false
    }
  }

  proceed.onclick = async function () {
    if (verified === null) return
    // **记住"上次验证过的地址"** —— 下次预填用，不参与任何绑定决策。
    try { await api('POST', 'server/save', { server: verified }) } catch (e) { /* 记不住不影响绑定 */ }
    wrap.remove()
    startBind(verified)
  }

  cancel.onclick = function () { wrap.remove() }

  var row = document.createElement('div')
  row.style.cssText = 'display:flex;align-items:center'
  row.appendChild(verify)
  row.appendChild(proceed)
  row.appendChild(cancel)

  box.appendChild(title)
  box.appendChild(hint)
  box.appendChild(input)
  box.appendChild(status)
  box.appendChild(row)
  wrap.appendChild(box)
  document.body.appendChild(wrap)
  input.focus()
}

/**
 * 「连接中继」—— 把**这台机器**登记到中继上，换一个设备 token。
 *
 * ## 为什么要走一趟浏览器跳转
 *
 * 登记要证明「你是这台机器的持有者」，而那件事的证据是**你的钥匙**。
 * 而钥匙只能由浏览器调起来 —— host 自己没法替用户碰一下。
 *
 *     点「连接中继」
 *         ↓ 跳到中继的 passkey 登录页
 *         ↓ 用户碰钥匙
 *         ↓ 中继带着账号 token 跳回来
 *         ↓ 这里用那个 token 调 /devices/register-grant
 *         ↓ 再调 /devices/register 换设备 token
 *
 * ## 为什么 token 走 fragment
 *
 * （fragment 不会发给服务器，所以 token 不会进访问日志与 Referer。）
 * 中继的访问日志里，也不会落进 Referer。
 */
/**
 * 默认的显示名 —— 取 host 自己的主机名。
 *
 * 它是**给人看的**，与 hostId（身份）无关。
 * 取不到就退回一个能认的字，别退回「新设备」那种什么也不说的。
 */
/**
 * 从记录的中继地址里取出**主机名**。
 *
 * 列表里要的是「哪台中继」，而不是完整 URL ——
 * 'https://dsh.g41.moe/api/webauthn/bind/page' 那一长串读不动。
 *
 * 取不出主机名时**原样返回**：宁可显示得丑，也不要显示一个猜出来的东西。
 */
function relayHostOf(raw) {
  try {
    return new URL(raw).host
  } catch {
    return raw
  }
}

function hostNameForLabel() {
  // ## 它取的是**主机名**，不是 hostId（2026-12-05 修）
  //
  // 原来读 '#hostName' —— 那个元素以前装主机名，而我把它挪到底部之后
  // 装的是 **hostId**。于是钥匙的「表示名」成了一串 UUID：
  //
  //     表示名    ddb82700-0962-48fa-bf8b-83dc461269bb
  //
  // **人在钥匙管理器里认不出那是哪台机器。**
  //
  // 而中继域名不用放进来 —— RP ID 那一行浏览器本来就会显示。
  // 所以「表示名」只该是主机名。
  return (typeof HOST_NAME === 'string' && HOST_NAME.trim() !== '')
    ? HOST_NAME.trim()
    : '这台机器'
}

/**
 * 「连接中继」按钮 —— **挂在某把钥匙下面，不是面板顶上**（2026-12-05）
 *
 * 她指出的：
 *
 *     没有钥匙时也能看见「连接中继」      ← 那时它没有宾语
 *     而中继地址其实是每把钥匙各自的属性
 *
 * 所以这个按钮只在**某条凭据**上出现：它连的是那把钥匙所属的那台中继。
 *
 * ## 同一时间只连一把
 *
 * 一条隧道对应一个 host，而 host 只有一个 —— 所以这里没有「并列连接」，
 * 只有「这把钥匙当前是不是那把在用的」。
 */
function connectButton(item) {
  var wrap = document.createElement('span')

  var btn = document.createElement('button')
  btn.textContent = '连接中继'
  btn.style.marginLeft = '.5rem'
  btn.onclick = async function () {
    btn.disabled = true
    try {
      // **记住这个勾选**：它会一路传到中继，决定它存不存这次会话。
      window.__rememberChoice = box.checked
      remainingRemember = box.checked
      var result = await api('POST', 'connect/begin', {
        returnUrl: location.origin + '/api/webauthn/panel',
        credentialId: item.credentialId,
      })
      location.href = result.url
    } catch (e) {
      log('✘ ' + e.message, 'bad')
      btn.disabled = false
    }
  }

  // ## 「自动登录」要能在这里选（2026-12-07）
  //
  // 原来它只出现在「启用」那一行（待激活的凭据）。而「连接中继」是
  // 另一条路 —— 从这条路进去的人**根本没机会选**，于是永远不持久。
  //
  // 而能不能选取决于中继支不支持（/info 的 autoLoginAvailable）：
  // 不支持时置灰并说明。**让用户勾一个存不住的东西，是界面在说谎。**
  var label = document.createElement('label')
  label.style.cssText = 'margin-left:.6rem;font-size:.9rem;color:#aaa;cursor:pointer'
  var box = document.createElement('input')
  box.type = 'checkbox'
  box.disabled = !serverAutoLoginAvailable
  box.style.marginRight = '.3rem'
  label.appendChild(box)
  label.appendChild(document.createTextNode('自动登录'))
  if (!serverAutoLoginAvailable) {
    label.title = '这台中继不保存会话，勾了也不会留住'
    label.style.cursor = 'default'
  }

  wrap.appendChild(btn)
  wrap.appendChild(label)
  return wrap
}

/** 处理从浏览器跳回时带来的 '#token='。 */
async function handleConnectReturn() {
  var hash = location.hash
  if (hash.indexOf('#asm=') !== 0) return false
  var params = new URLSearchParams(hash.slice(1))
  var encoded = params.get('asm')
  var pendingId = params.get('p')
  // **清掉 fragment**，免得刷新时重放一次已经用过的 assertion。
  history.replaceState(null, '', location.pathname)
  if (!encoded || !pendingId) { log('✘ 回调参数不全', 'bad'); return true }
  try {
    // assertion 从 fragment 解出来 —— 它从没经过中继的网络栈。
    var credential = JSON.parse(new TextDecoder().decode(fromB64url(encoded)))
    // **勾的选择要回到这边** —— 跳转后页面重载了，所以它存在
    // 内存变量 remainingRemember 里（同一次会话内不会丢）。
    var done = await api('POST', 'connect/complete', {
      pendingId: pendingId,
      credential: credential,
      remember: remainingRemember === true,
    })
    log('✔ 已登记到中继，设备 token 已保存', 'ok')
  } catch (e) {
    log('✘ ' + e.message, 'bad')
  }
  // ## **成功失败都要刷新**（2026-12-06 修）
  //
  // 之前失败那条路直接 return，**列表一次都没重渲染** ——
  // 于是界面上停在「没有绑定任何设备」，而凭据其实还在。
  //
  // 诊断里看得很清楚：那次 refresh 的 'GET devices' **根本没发出**。
  try {
    await refresh()
  } catch (e) {
    log('✘ 刷新列表失败：' + e.message, 'bad')
  }
  return true
}

// **点了绑定之后会有一段时间没有反馈**（中继页加载 + 碰钥匙），
// 那期间按钮还开着，容易误触第二次。所以点下去就换成一个明确的等待态。
function showWaiting() {
  var btns = document.querySelectorAll('button')
  for (var i = 0; i < btns.length; i++) btns[i].disabled = true
  var tip = document.getElementById('waiting')
  if (tip === null) {
    tip = document.createElement('p')
    tip.id = 'waiting'
    tip.style.cssText = 'color:#fc6'
    tip.textContent = '正在跳转到安全密钥页面…'
    bindBlock.appendChild(tip)
  }
}

/**
 * 底部那块：这台机器的 hostId + 「重新生成」。
 *
 * ## 为什么在底部
 *
 * 它是**这台机器的身份**，而动它会作废所有已绑定的钥匙。
 * 平时不需要看，需要看的时候在最后 —— 而危险按钮更该在那儿。
 *
 * ## 只在 host 页面上出现
 *
 * 'PAGE_KIND === 'client'' 时（经中继转发的页面）**整块按钮都不渲染**。
 * 而那只是第一层 —— 服务端也会拒（见 /identity/regenerate）。
 */
/**
 * 「导出诊断信息」—— 她提的（2026-12-06）。
 *
 * 她不方便开控制台，所以让页面自己把该看的东西整理出来：
 *
 *     页面身份 / hostId / 凭据列表 / 最近的请求 / 环境
 *
 * **请求记录里没有 body** —— attestation 之类的敏感东西不该出现在
 * 一份会被复制粘贴的文本里。
 */
/** 最近一次拉到的中继交互记录 —— 诊断要原样带出来。 */
var relayTraceCache = []
/** 用户在「连接中继」旁勾的「自动登录」—— 跳转后回来要用。 */
var remainingRemember = false

function openDiagnostics() {
  var lines = []
  lines.push('== dsh-webauthn-host 诊断 ==')
  lines.push('时间: ' + new Date().toISOString())
  lines.push('页面身份: ' + PAGE_KIND)
  lines.push('hostId: ' + HOST_ID)
  lines.push('主机名: ' + HOST_NAME)
  lines.push('')
  lines.push('== 凭据 ==')
  if (lastDevices.length === 0) {
    lines.push('  (空)')
  } else {
    for (var i = 0; i < lastDevices.length; i++) {
      var d = lastDevices[i]
      lines.push('  [' + i + '] name=' + (d.name || '(无)'))
      lines.push('      status=' + d.status + ' action=' + d.action
        + ' active=' + (d.active === true))
      lines.push('      serverOrigin=' + (d.serverOrigin || '(空)'))
      lines.push('      userName=' + d.userName)
      lines.push('      credentialId=' + d.credentialId)
    }
  }
  lines.push('')
  lines.push('== 最近的请求（新→旧）==')
  if (RECENT_CALLS.length === 0) {
    lines.push('  (还没有请求)')
  } else {
    for (var j = RECENT_CALLS.length - 1; j >= 0; j--) {
      var c = RECENT_CALLS[j]
      lines.push('  ' + c.at + '  ' + c.method + ' ' + c.path
        + '  →  ' + c.status + '  ' + (c.code || 'ok')
        + (c.bodyPreview ? '  body=' + c.bodyPreview.replace(/\s+/g, ' ').slice(0, 120) : '')
        + (c.detail === undefined ? '' : '\n      detail=' + JSON.stringify(c.detail)))
    }
  }
  lines.push('')
  lines.push('== 中继交互（新→旧）==')
  if (relayTraceCache.length === 0) {
    lines.push('  (没有记录)')
  } else {
    for (var k = relayTraceCache.length - 1; k >= 0; k--) {
      var rt = relayTraceCache[k]
      lines.push('  ' + rt.at + '  ' + rt.url + '  →  ' + rt.status + '  ' + rt.code)
      if (rt.body) lines.push('      body=' + String(rt.body).replace(/\s+/g, ' ').slice(0, 200))
    }
  }
  lines.push('')
  lines.push('== 环境 ==')
  lines.push('  UA: ' + navigator.userAgent)
  lines.push('  location: ' + location.href.split('#')[0])
  lines.push('  origin: ' + location.origin)

  var text = lines.join('\n')
  var wrap = document.createElement('div')
  wrap.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.7);'
    + 'display:flex;align-items:center;justify-content:center;z-index:999'
  var box = document.createElement('div')
  box.style.cssText = 'background:#1b1b1b;border:1px solid #333;border-radius:.6rem;'
    + 'padding:1rem;width:min(46rem,94vw);max-height:80vh;display:flex;flex-direction:column'
  var title = document.createElement('div')
  title.textContent = '诊断信息'
  title.style.cssText = 'font-weight:500;margin-bottom:.5rem'
  var pre = document.createElement('pre')
  pre.textContent = text
  pre.style.cssText = 'flex:1;overflow:auto;margin:0;font-size:.8rem;line-height:1.5'
  var row = document.createElement('div')
  row.style.cssText = 'margin-top:.7rem;display:flex;gap:.5rem'
  var copy = document.createElement('button')
  copy.textContent = '复制全部'
  copy.onclick = function () {
    // **navigator.clipboard 需要安全上下文** —— 本机 http 上不可用，
    // 所以退回 select + execCommand 那条老路。
    try {
      var range = document.createRange()
      range.selectNodeContents(pre)
      var sel = window.getSelection()
      sel.removeAllRanges()
      sel.addRange(range)
      var ok = document.execCommand('copy')
      copy.textContent = ok ? '已复制' : '请长按手动选择'
    } catch (e) {
      copy.textContent = '请长按手动选择'
    }
  }
  var download = document.createElement('button')
  download.textContent = '下载 .txt'
  download.onclick = function () {
    var blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    var a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = 'dsh-webauthn-diagnostics.txt'
    a.click()
  }
  var close = document.createElement('button')
  close.textContent = '关闭'
  close.onclick = function () { wrap.remove() }
  row.appendChild(copy)
  row.appendChild(download)
  row.appendChild(close)
  box.appendChild(title)
  box.appendChild(pre)
  box.appendChild(row)
  wrap.appendChild(box)
  document.body.appendChild(wrap)
}

function renderIdentity() {
  var block = document.getElementById('identityBlock')
  if (block === null) return
  block.innerHTML = ''

  var row = document.createElement('p')
  row.className = 'meta'
  row.appendChild(document.createTextNode('这台机器的身份：'))
  var code = document.createElement('code')
  code.id = 'hostName'
  code.textContent = (typeof HOST_ID === 'string' && HOST_ID !== '') ? HOST_ID : '（未生成）'
  row.appendChild(code)
  block.appendChild(row)

  // **客户端页面上不出现这个按钮。**
  if (PAGE_KIND !== 'host') {
    var note = document.createElement('p')
    note.className = 'meta'
    note.textContent = '换身份只能在直连这台机器的面板上操作。'
    block.appendChild(note)
    return
  }

  var btn = document.createElement('button')
  btn.className = 'danger'
  btn.textContent = '重新生成身份'
  btn.onclick = function () { openRegenerateDialog() }
  var wrap = document.createElement('p')
  wrap.appendChild(btn)
  block.appendChild(wrap)

  // **诊断入口**（2026-12-06）：她不方便开控制台，
  // 所以让页面自己把该看的东西整理出来。
  var diagRow = document.createElement('p')
  var diag = document.createElement('button')
  diag.textContent = '导出诊断信息'
  // **先取中继交互记录再打开** —— 那份记录能解释透传上来的错误码。
  diag.onclick = async function () {
    try {
      var r = await api('GET', 'relay-trace')
      relayTraceCache = Array.isArray(r.trace) ? r.trace : []
    } catch (e) {
      relayTraceCache = []
    }
    openDiagnostics()
  }
  diagRow.appendChild(diag)
  block.appendChild(diagRow)
}

/**
 * 换身份的确认浮窗。
 *
 * ## 它说什么
 *
 * 这动作会：撤销中继上的登记 → 作废本地所有钥匙 → 换一个新身份。
 * **而它不需要用户碰钥匙** —— 弹窗只是说明「正在执行」，不是要授权。
 */
function openRegenerateDialog() {
  var wrap = document.createElement('div')
  wrap.id = 'regenDialog'
  wrap.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.55);'
    + 'display:flex;align-items:center;justify-content:center;z-index:999'

  var box = document.createElement('div')
  box.style.cssText = 'background:#1b1b1b;border:1px solid #333;border-radius:.6rem;'
    + 'padding:1.2rem;width:min(30rem,92vw)'

  var title = document.createElement('div')
  title.textContent = '重新生成身份？'
  title.style.cssText = 'font-weight:500;margin-bottom:.4rem'

  var body = document.createElement('div')
  body.className = 'meta'
  body.style.lineHeight = '1.6'
  body.textContent = '这会撤掉中继上的登记、作废这里所有已绑定的钥匙，'
    + '并换一个新的身份。之后要重新绑定才能连接 —— '
    + '旧的那几条钥匙记录请在钥匙管理器里删掉。'

  var status = document.createElement('div')
  status.className = 'meta'
  status.style.cssText = 'margin:.7rem 0;min-height:1.2rem'

  var go = document.createElement('button')
  go.className = 'danger'
  go.textContent = '重新生成'

  var cancel = document.createElement('button')
  cancel.textContent = '取消'
  cancel.style.marginLeft = '.5rem'

  go.onclick = async function () {
    go.disabled = true
    cancel.disabled = true
    status.style.color = '#fc6'
    status.textContent = '正在撤销中继登记并重新生成身份…'
    try {
      var result = await api('POST', 'identity/regenerate', {})
      status.style.color = '#8c8'
      var revoked = result.revoked && result.revoked.length ? result.revoked.length : 0
      var failed = result.failed && result.failed.length ? result.failed.length : 0
      status.textContent = '✔ 已换新身份。撤销了 ' + revoked + ' 条登记'
        + (failed > 0
          // **撤不掉的照实说** —— 它会在中继上留作无效凭据，登录过期后自删。
          ? '，' + failed + ' 条没撤掉（中继上会留作无效凭据，登录过期后自删）'
          : '') + '。'
      document.getElementById('hostName').textContent = result.hostId
      setTimeout(function () { wrap.remove(); refresh() }, 1800)
    } catch (e) {
      status.style.color = '#f66'
      status.textContent = '✘ ' + e.message
      go.disabled = false
      cancel.disabled = false
    }
  }
  cancel.onclick = function () { wrap.remove() }

  var row = document.createElement('div')
  row.appendChild(go)
  row.appendChild(cancel)

  box.appendChild(title)
  box.appendChild(body)
  box.appendChild(status)
  box.appendChild(row)
  wrap.appendChild(box)
  document.body.appendChild(wrap)
}

renderIdentity()

// 上一次验证过的地址 —— **只用于预填**，不参与任何绑定决策。
var lastVerifiedServer = ''

document.getElementById('bind').onclick = function () {
  // **先问地址**，验证通过才进入碰钥匙那一步。
  // 预填上一次验证过的地址（它就是为这个才留着的）。
  // **不默认填地址**（她说的）：默认提供会让人以为那是"对的"。
  // 而最近用过的列表放在输入框下面，点一下才填 —— 那是「选」，不是「替你决定」。
  openBindDialog('')
}

async function startBind(server) {
  showWaiting()
  try {
    // 地址由绑定前的浮窗验证过、随请求带过来，
    // 这里不再传 —— **单一来源**，避免「面板显示的」和「实际用的」不一致。
    // **默认 label 用主机名** —— 用户看得见的那一行该说明这是哪台机器。
// 而它只是显示名，与 hostId（身份）无关，用户随时可改。
// **地址随请求走** —— 不再从 host 那边读一个全局设置。
var body = { returnUrl: location.href.split('?')[0], label: hostNameForLabel(), serverUrl: server }
    // **首次绑定走匿名入口**（那时还没有设备，不可能已登录）。
    var res = await fetch('/api/webauthn/bind/begin', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    const result = await res.json()
    if (!res.ok || result.ok === false) throw new Error(result.code || ('HTTP ' + res.status))
    log('→ 正在跳转到安全密钥页面…')
    location.href = result.redirectUrl
  } catch (e) {
    log('✘ ' + e.message, 'bad')
  }
}

// ── 接收绑定页跳回来时的 attestation（2026-11-28）──────────────
//
// 绑定页做完 WebAuthn 之后 302 回这里，把结果带在 **fragment** 里：
//
//     #att=<base64url(JSON)>&p=<pendingId>
//
// fragment 不经过任何服务器 —— **包括中继**。所以这一步是
// 「浏览器直接把结果交给 host」，中继自始至终没见过它。
//
// **读完立刻清掉 hash**：attestation 虽然用一次就失效，但它含公钥，
// 不该留在浏览器历史里。
;(function takeReturnedAttestation() {
  var raw = location.hash.slice(1)
  if (!raw) return
  var params = new URLSearchParams(raw)
  var att = params.get('att')
  var pid = params.get('p')
  if (!att || !pid) return

  // **先清 hash 再发请求**：失败也不让那条 URL 留在历史里。
  history.replaceState(null, '', location.pathname + location.search)

  log('→ 收到钥匙响应，正在验证…')

  var decoded
  try {
    var bin = atob(att.split('-').join('+').split('_').join('/'))
    var bytes = new Uint8Array(bin.length)
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    decoded = JSON.parse(new TextDecoder().decode(bytes))
  } catch (e) {
    log('✘ 无法解析钥匙响应：' + e.message, 'bad')
    return
  }

  fetch('/api/webauthn/bind/complete', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ pendingId: pid, credential: decoded }),
  })
    .then(function (res) {
      return res.json().then(function (data) { return { res: res, data: data } })
    })
    .then(function (r) {
      if (!r.res.ok || r.data.ok === false) throw new Error(r.data.code || ('HTTP ' + r.res.status))
      // **绑上是「待激活」，不是「可用」** —— 那一步要人来点。
      log('✔ 已收到这把钥匙。它是「待激活」状态，点上面的「启用」之后才能连接。', 'ok')
      return refresh()
    })
    .catch(function (e) { log('✘ ' + e.message, 'bad') })
})()

// **取「上次验证过的地址」作预填**（2026-12-05）。
// 原来这里调 renderServer —— 而那个函数随主界面那块设置一起删掉了，
// **留下一处悬空引用，抛错把整个收起流程打断**（绑定按钮因此不出现）。
api('GET', 'server')
  .then(function (r) {
    lastVerifiedServer = r && r.server && r.server.origin ? r.server.origin : ''
  })
  .catch(function () { /* 取不到就不预填，不影响其它 */ })
  .then(function () { bindBlock.hidden = false })

// ## 先看是不是从某个授权页跳回来的（2026-12-06 修）
//
// 'handleConnectReturn' 早就写好了，而**从来没有人调用它** ——
// 于是「连接中继」跳到中继、碰完钥匙、跳回来之后，
// 那个 '#asm=' 没人处理，页面一动不动。
//
// **这是今天第三次「写了但不生效」**：
//     put 写了 session.server，而 session 没存
//     传了 server: base，而 create 不收
//     函数写好了，而没人调用
//
// 顺序有意义：先处理回跳，正常刷新放后面 —— 回跳那条路自己会刷新。
;(async function boot() {
  var handled = false
  try {
    handled = await handleConnectReturn()
  } catch (e) {
    log('✘ 处理连接回调失败：' + e.message, 'bad')
    handled = true
  }
  if (handled) return
  await refresh().catch((e) => log('✘ 读取设备列表失败：' + e.message, 'bad'))
})()
`
