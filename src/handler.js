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
    const path = url.pathname.replace(/^\/api\/passkey(-bind)?/, '') || '/'
    const method = req.method ?? 'GET'

    // **匿名入口只做绑定，绝不放管理动作。**
    if (options.allowAnonymous === true) {
      if (!isLoopback(req)) {
        // 不告诉对方「差在哪」—— 那等于确认「这个入口存在且只差一个条件」。
        return json(res, 403, { ok: false, code: 'FORBIDDEN' })
      }
      if (method === 'POST' && path === '/bind/begin') {
        const body = await readBody(req)
        if (body === null) return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
        const result = await deps.bindApi.begin({
          returnUrl: body.returnUrl, label: body.label, serverUrl: body.serverUrl,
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
      res.end(renderPanel({ hostId: deps.hostId }))
      return undefined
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
        })
        return json(res, result.ok ? 200 : 400, result)
      }
      const credentialId = body.credentialId
      if (typeof credentialId !== 'string') return json(res, 400, { ok: false, code: 'INVALID_MESSAGE' })
      const result = path === '/revoke' ? deps.admin.revoke(credentialId)
        : path === '/disconnect' ? deps.admin.disconnect(credentialId)
          : path === '/activate' ? deps.admin.activate(credentialId)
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
export function renderPanel({ hostId }) {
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
    + '  li { display:flex; align-items:center; gap:.75rem; padding:.8rem; margin:.5rem 0; border:1px solid #333; border-radius:.5rem }\n'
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
    + '<p class="sub"><code>' + esc(hostId) + '</code></p>\n'
    + '<p><button id="bind">绑定一把新的安全密钥</button></p>\n'
    + '<p><input id="server" placeholder="中继地址（留空用默认）" style="width:22rem;padding:.4rem;border-radius:.4rem;border:1px solid #444;background:#1a1a1a;color:#eee"></p>\n'
    + '<ul id="list"></ul>\n'
    + '<pre id="out">就绪。</pre>\n'
    + '<script>\n'
    + PANEL_SCRIPT
    + '</script>\n'
}

const PANEL_SCRIPT = String.raw`
const out = document.getElementById('out')
const listEl = document.getElementById('list')
const log = (msg, cls) => {
  out.innerHTML += (cls ? '<span class="' + cls + '">' + msg + '</span>' : msg) + String.fromCharCode(10)
}

async function api(method, path, body) {
  const res = await fetch('/api/passkey/' + path, {
    method: method,
    headers: { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const data = await res.json()
  if (!res.ok || data.ok === false) throw new Error(data.code || ('HTTP ' + res.status))
  return data
}

function row(item) {
  const li = document.createElement('li')
  if (item.active) li.className = 'active'
  const grow = document.createElement('div')
  grow.className = 'grow'
  const name = document.createElement('div')
  name.className = 'name'
  name.textContent = item.name || '未命名设备'
  const meta = document.createElement('div')
  meta.className = 'meta'
  meta.textContent = (item.status !== 'active' ? '○ 待激活 · ' : (item.active ? '● 正在连接 · ' : ''))
    + (item.userName || item.credentialId)
  grow.appendChild(name)
  grow.appendChild(meta)
  li.appendChild(grow)

  const btn = document.createElement('button')
  if (item.action === 'activate') {
    // **待激活的排在前面、按钮是「启用」** —— 它是绑定的最后一道人工闸。
    btn.textContent = '启用'
    btn.onclick = () => act(btn, 'activate', item)
  } else if (item.action === 'disconnect') {
    btn.textContent = '断开'
    btn.onclick = () => act(btn, 'disconnect', item)
  } else {
    btn.textContent = '作废'
    btn.className = 'danger'
    btn.onclick = () => act(btn, 'revoke', item)
  }
  li.appendChild(btn)
  return li
}

async function act(btn, action, item) {
  if (action === 'revoke' && !confirm('作废「' + (item.name || '未命名设备') + '」？\n\n'
    + '这把钥匙从此连不上这台机器。完成了会告诉你该去钥匙里删哪一条。')) return
  btn.disabled = true
  try {
    const result = await api('POST', action, { credentialId: item.credentialId })
    if (action === 'revoke' && result.revocation) log('✔ 已作废。' + result.revocation.hint, 'ok')
    else if (action === 'disconnect') log('✔ 已断开。', 'ok')
    else if (action === 'activate') log('✔ 已启用，这台设备现在可以连接了。', 'ok')
    else log('✔ 完成。', 'ok')
    await refresh()
  } catch (e) {
    log('✘ ' + e.message, 'bad')
  } finally {
    btn.disabled = false
  }
}

async function refresh() {
  const data = await api('GET', 'devices')
  listEl.innerHTML = ''
  if (data.devices.length === 0) {
    const li = document.createElement('li')
    li.textContent = '还没有绑定任何设备。'
    listEl.appendChild(li)
    return
  }
  for (const item of data.devices) listEl.appendChild(row(item))
}

document.getElementById('bind').onclick = async () => {
  try {
    // **服务器地址由用户填**（2026-11-28）：插件不该默认假定一台中继。
    // 留空就用配置里那台；填了必须是 https 且在允许名单里。
    var serverUrl = (document.getElementById('server').value || '').trim()
    var body = { returnUrl: location.href.split('?')[0], label: '新设备' }
    if (serverUrl) body.serverUrl = serverUrl
    // **首次绑定走匿名入口**（那时还没有设备，不可能已登录）。
    var res = await fetch('/api/passkey-bind/bind/begin', {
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

refresh().catch((e) => log('✘ 读取设备列表失败：' + e.message, 'bad'))
`
