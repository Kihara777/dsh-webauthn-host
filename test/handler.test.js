/**
 * 单元测试：HTTP 分派层。
 *
 * `index.js` 只负责挂载，真正决定「谁能调什么」的是这里。
 * **它错了的方向只有一个：放行了不该放行的入口。** 所以每条拒绝都单独测。
 *
 * 用伪造的 req/res —— 这一层不依赖 dsh，也不依赖真网络。
 */
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { handle, isLoopback, whenFinished } from '../src/handler.js'
import { BindApi } from '../src/bind-api.js'
import { BindingSessions } from '../src/binding-sessions.js'
import { AdminApi } from '../src/admin-api.js'
import { HostCredentialStore } from '../src/host-credentials.js'
import { ActiveCredentials } from '../src/account-tokens.js'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const HOST_ID = '01JGXQ000000000000000000AA'

/** 伪造一次请求 + 捕获响应。 */
function fakeReq({ method = 'GET', url = '/', body, remoteAddress = '127.0.0.1', headers = { host: 'localhost:8625' } } = {}) {
  const chunks = body === undefined ? [] : [Buffer.from(JSON.stringify(body))]
  return {
    method,
    url,
    headers,
    socket: { remoteAddress },
    async *[Symbol.asyncIterator]() { for (const c of chunks) yield c },
    on() {},
  }
}

function fakeRes() {
  const captured = { status: undefined, body: undefined, ended: false }
  return {
    captured,
    writableEnded: false,
    writeHead(status) { captured.status = status; this.writableEnded = true },
    end(text) { captured.body = text; this.writableEnded = true },
    on() {},
    destroy() {},
  }
}

function makeDeps({ passkeyService } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'pk-'))
  const credentials = new HostCredentialStore(join(dir, 'c.json'))
  const activeCredentials = new ActiveCredentials()
  const sessions = new BindingSessions()
  const passkey = passkeyService ?? {
    // **beginRegistration 现在是必需的**：challenge 由它出、放进 fragment，
    // 中继看不到。少了这个方法，begin 直接抛。
    async beginRegistration({ hostId }) {
      return { options: { challenge: 'CHAL', rp: { id: 'r' } }, userHandle: 'UH' }
    },
    async finishLogin() { return { ok: true, credentialId: 'x', account: 'passkey:u' } },
    async finishRegistration() { return { ok: true, credentialId: 'new', publicKey: 'pk', counter: 0, userName: HOST_ID } },
  }
  const bindApi = new BindApi({
    sessions, passkey, credentials, hostId: HOST_ID,
    bindBaseUrl: 'https://relay.test/api/webauthn/bind/page',
  })
  const admin = new AdminApi({ credentials, activeCredentials, bindApi, hostId: HOST_ID })
  return { passkey, credentials, activeCredentials, sessions, bindApi, admin, hostId: HOST_ID }
}

const run = async (deps, reqOpts, options) => {
  const req = fakeReq(reqOpts)
  const res = fakeRes()
  await handle(req, res, deps, options)
  return { status: res.captured.status, body: res.captured.body ? JSON.parse(res.captured.body) : undefined }
}

// ── 回环判断 ───────────────────────────────────────────────────

test('回环：127.0.0.1 / ::1 / IPv4 映射形态都算', () => {
  for (const addr of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) {
    assert.equal(isLoopback({ socket: { remoteAddress: addr }, headers: {} }), true, addr)
  }
})

test('回环：有 X-Forwarded-For 时不认 —— 那说明不是直接打过来的', () => {
  // 反代后的请求 remoteAddress 也是回环，但它可能是从任何地方转来的。
  assert.equal(isLoopback({
    socket: { remoteAddress: '127.0.0.1' },
    headers: { 'x-forwarded-for': '203.0.113.9' },
  }), false)
})

test('回环：外部地址不算', () => {
  assert.equal(isLoopback({ socket: { remoteAddress: '192.168.1.5' }, headers: {} }), false)
})

// ── 匿名入口 ───────────────────────────────────────────────────

test('匿名入口：非回环也能发起绑定 —— 兜底改成了「待激活」', async () => {
  const deps = makeDeps()
  deps.admin.rememberVerifiedServer('https://relay.test')
  const result = await run(deps, {
    method: 'POST', url: '/api/webauthn/bind/begin',
    // **returnUrl 要与请求同源**（判据改过了）。
    body: { returnUrl: 'http://localhost:8625/api/webauthn/panel' },
    // 手机上访问时就是局域网地址，不是回环。
    remoteAddress: '192.168.31.5',
  }, { allowAnonymous: true })
  // **2026-11-28 改**：原来在这里拒。现在物理在场的证明挪到了
  // 「必须在 host 面板上点启用」—— 那更强，而且不挡手机。
  assert.equal(result.status, 200)
  assert.equal(result.body.ok, true)
})

test('匿名入口：回环可以发起绑定', async () => {
  const deps = makeDeps()
  const result = await run(deps, {
    method: 'POST', url: '/api/webauthn/bind/begin',
    body: { returnUrl: 'http://localhost:8625/admin', label: '手机' },
  }, { allowAnonymous: true })
  assert.equal(result.status, 200)
  assert.equal(result.body.ok, true)
  assert.ok(result.body.redirectUrl)
})

test('匿名入口：**不放管理动作** —— 这是这条路由最要紧的一条', async () => {
  const deps = makeDeps()
  const result = await run(deps, {
    method: 'GET', url: '/api/webauthn/bind/devices',
  }, { allowAnonymous: true })
  // 即便来自回环，匿名路由也只做绑定。
  assert.equal(result.status, 404)
  assert.equal(result.body.code, 'NOT_IMPLEMENTED')
})

// ── 管理入口 ───────────────────────────────────────────────────

test('管理入口：列设备', async () => {
  const deps = makeDeps()
  const result = await run(deps, { method: 'GET', url: '/api/webauthn/devices' })
  assert.equal(result.status, 200)
  assert.deepEqual(result.body.devices, [])
})

test('管理入口：作废不存在的凭据 → 409', async () => {
  const deps = makeDeps()
  const result = await run(deps, {
    method: 'POST', url: '/api/webauthn/revoke', body: { credentialId: 'nope' },
  })
  // **409 而不是 500**：状态不允许不是服务器出错。
  assert.equal(result.status, 409)
  assert.equal(result.body.code, 'UNKNOWN_CREDENTIAL')
})

test('管理入口：缺 credentialId → 400', async () => {
  const deps = makeDeps()
  const result = await run(deps, { method: 'POST', url: '/api/webauthn/revoke', body: {} })
  assert.equal(result.status, 400)
  assert.equal(result.body.code, 'INVALID_MESSAGE')
})

test('管理入口：坏 JSON → 400，不是崩掉', async () => {
  const deps = makeDeps()
  const req = fakeReq({ method: 'POST', url: '/api/webauthn/revoke' })
  // 手工塞一段坏 JSON
  req[Symbol.asyncIterator] = async function* () { yield Buffer.from('{oops') }
  const res = fakeRes()
  await handle(req, res, deps)
  assert.equal(res.captured.status, 400)
})

test('未知路径 → 404，不是静默成功', async () => {
  const deps = makeDeps()
  const result = await run(deps, { method: 'GET', url: '/api/webauthn/nope' })
  assert.equal(result.status, 404)
  assert.equal(result.body.code, 'NOT_IMPLEMENTED')
})

test('规则：正在使用的凭据不能作废，理由是「先断开」', async () => {
  const deps = makeDeps()
  deps.credentials.put({ credentialId: 'a', publicKey: 'pk', name: '手机', hostId: HOST_ID })
  deps.activeCredentials.attach('a', 'dev', { close() {} })
  const result = await run(deps, { method: 'POST', url: '/api/webauthn/revoke', body: { credentialId: 'a' } })
  assert.equal(result.status, 409)
  assert.equal(result.body.code, 'IN_USE')
  assert.match(result.body.hint, /先断开/)
})

test('卸载时把挂着的响应收掉 —— 否则 dsh 关不掉', async () => {
  const deps = makeDeps()
  // 造一个「请求进来了但一直不 end」的响应
  const res = fakeRes()
  res.writeHead = function () { /* 故意不结束 */ }
  res.end = function () { /* 同上 */ }
  res.destroy = function () { this.destroyed = true }

  const pending = handle(fakeReq({ method: 'GET', url: '/api/webauthn/devices' }), res, deps)
  await pending
  // 这一条请求其实已经走完了，但 res 没 end —— 它仍然登记着。
  const closed = whenFinished()
  assert.equal(closed, 1)
  assert.equal(res.destroyed, true)
})

test('GET /panel 返回整页，且脚本能解析 —— 2026-11-27 那三个 bug 的回旋镖', async () => {
  const deps = makeDeps()
  // **不能走 run()**：它把响应体当 JSON 解析，而这一条返回的是 HTML。
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  assert.match(html, /设备与凭据/)
  const script = html.match(/<script>([\s\S]*?)<\/script>/)
  assert.ok(script, '面板页里没有脚本块')
  // **这一条必须过**：整个脚本解析失败 = 按钮点了没反应，而服务端一切正常。
  assert.doesNotThrow(() => new Function(script[1]), '面板脚本有语法错误')
})

// ── 待激活（绑定的最后一道闸）────────────────────────────────────

test('新绑定的凭据是待激活，不能直接用来连接', () => {
  const deps = makeDeps()
  deps.credentials.put({ credentialId: 'a', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  // **这是恶意绑定的兜底**：前两层挡不住「有人在正确时间点抢先完成」。
  assert.equal(deps.credentials.isUsable('a'), false)
  assert.equal(deps.credentials.get('a').status, 'pending')
})

test('待激活的排在列表最前，动作是「启用」', async () => {
  const deps = makeDeps()
  deps.credentials.put({ credentialId: 'old', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  deps.credentials.activate('old')
  deps.credentials.put({ credentialId: 'new', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })

  const result = await run(deps, { method: 'GET', url: '/api/webauthn/devices' })
  // **待激活的更靠前** —— 它等着人处理，而人打开面板就是要处理它。
  assert.equal(result.body.devices[0].credentialId, 'new')
  assert.equal(result.body.devices[0].action, 'activate')
  assert.equal(result.body.devices[1].action, 'revoke')
})

test('POST /activate 启用之后就能用了', async () => {
  const deps = makeDeps()
  deps.credentials.put({ credentialId: 'a', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  const result = await run(deps, { method: 'POST', url: '/api/webauthn/activate', body: { credentialId: 'a' } })
  assert.equal(result.status, 200)
  assert.equal(result.body.status, 'active')
  assert.equal(deps.credentials.isUsable('a'), true)
})

test('启用一条不存在的凭据 → 409', async () => {
  const deps = makeDeps()
  const result = await run(deps, { method: 'POST', url: '/api/webauthn/activate', body: { credentialId: 'nope' } })
  assert.equal(result.status, 409)
  assert.equal(result.body.code, 'UNKNOWN_CREDENTIAL')
})

test('重新注册一把已在用的钥匙，不打回待激活', () => {
  const deps = makeDeps()
  deps.credentials.put({ credentialId: 'a', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  deps.credentials.activate('a')
  // 更新（pubkey 变了，比如换了同类设备）
  deps.credentials.put({ credentialId: 'a', publicKey: 'pk2', hostId: HOST_ID, userName: HOST_ID })
  // **已有的授权不该因为一次更新被撤销** —— 那会让用户莫名断线。
  assert.equal(deps.credentials.get('a').status, 'active')
})


test('面板脚本能解析跳回来的 attestation', async () => {
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body

  // 这一段是「浏览器直接把结果交给 host」的落点 —— 它坏了，
  // 绑定页做完 WebAuthn 之后结果就丢了，而表现是「碰了钥匙但没反应」。
  assert.match(html, /location\.hash/, '面板没有读 fragment')
  assert.match(html, /history\.replaceState/, '读完没有清 hash —— attestation 会留在历史里')
  assert.match(html, /\/api\/webauthn\/bind\/complete/, '没有把结果交给 host')
})

test('清 hash 在发请求之前 —— 失败也不留那条 URL', async () => {
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1]
  const clearAt = script.indexOf('history.replaceState')
  const fetchAt = script.indexOf('/api/webauthn/bind/complete')
  // **顺序有意义**：先清再发，请求失败时那条带 attestation 的 URL 也不在了。
  assert.ok(clearAt > 0 && fetchAt > 0 && clearAt < fetchAt, '清 hash 应当在发请求之前')
})

test('**自动登录复选框：中继不支持时置灰**', async () => {
  // 让用户勾一个存不住的东西，是界面在说谎。
  const deps = makeDeps()
  // 中继说不支持
  deps.admin = { ...deps.admin, relayAutoLoginAvailable: async () => false }
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  assert.match(html, /serverAutoLoginAvailable/, '面板没有读这个开关')
  assert.match(html, /box\.disabled = !serverAutoLoginAvailable/, '没有置灰逻辑')
})

test('**勾了却没存住要说出来**', async () => {
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  // 那是「看起来生效了，实际没有」的最坏失败形态。
  assert.match(html, /sessionPersisted === false/, '没有检查存储结论')
  assert.match(html, /自动登录没有生效/, '没有把那句话说出来')
})

test('remember 一路带进请求体', async () => {
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  assert.match(html, /body\.remember = extra\.remember/, '没有把勾选带进请求体')
})

test('**不用 res.ok 判断 api() 的返回值** —— 它已经是解析后的对象', async () => {
  // 2026-12-04 踩到：`var res = await api(...)` 之后写 `if (!res.ok) return`，
  // 而 api() 返回的是对象（没有 ok 字段）→ 永远 return →
  // **复选框永远置灰，而界面看起来只是「中继不支持」**。
  // 那是「静默错误」的典型：不报错，而行为错。
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const script = res.captured.body.match(/<script>([\s\S]*?)<\/script>/)[1]
  // 直接判：loadServerInfo 里不许对 api() 的结果取 .ok
  const fn = script.slice(script.indexOf('async function loadServerInfo'), script.indexOf('async function refresh'))
  // **跳过注释** —— 那段注释里正写着「if (!res.ok) return」这句反例。
  const code = fn.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')
  assert.equal(/\.ok\b/.test(code), false, 'loadServerInfo 里还在用 .ok')
  assert.equal(/\.json\(\)/.test(code), false, 'loadServerInfo 里还在调 .json()')
})

test('**没有钥匙时，面板上没有「连接中继」**', async () => {
  // 2026-12-05 她指出的第一条：没有钥匙时也能看见「连接中继」——
  // 而那时它没有宾语。
  //
  // 现在这个按钮挂在每把钥匙那一行上（connectButton(item)），
  // 而列表为空时一行都没有。
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  // 全局那一块已经删掉了。
  assert.equal(html.includes('id="connectBlock"'), false, '面板顶上还有全局的连接块')
  // 按钮只由 connectButton 产生，而它接受一条凭据。
  assert.match(html, /function connectButton\(item\)/, '没有按凭据生成连接按钮')
})

test('**每把钥匙显示自己的中继地址**', async () => {
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  assert.match(html, /item\.serverOrigin/, '凭据行没有显示中继地址')
})

test('**绑定前先问中继地址，验证通过才继续**', async () => {
  // 2026-12-05 她定的：地址不是主界面上的一块设置，
  // 而是绑定前那一次的前置验证 —— **只在被用到的瞬间出现**。
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  // 主界面上那块常驻设置已经没了
  assert.equal(html.includes('id="serverBlock"'), false, '主界面还有中继设置块')
  // 浮窗存在，且「继续绑定」默认禁用（验证通过才放开）
  assert.match(html, /function openBindDialog/, '没有绑定前的地址浮窗')
  assert.match(html, /proceed\.disabled = true/, '「继续绑定」默认没有禁用')
  assert.match(html, /openBindDialog\(''\)/, '默认填了地址 —— 那会让人以为那是对的')
})

test('地址随绑定请求走，不从全局设置读', async () => {
  const deps = makeDeps()
  const res = fakeRes()
  await handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps)
  const html = res.captured.body
  assert.match(html, /serverUrl: server/, '绑定请求没有带地址')
})

test('**换 hostId 只在 host 页面上允许** —— 界面隐藏不是权限', () => {
  // 2026-12-05 她定的：禁止 hostId 变更通过远程连接访问。
  //
  // 页面那边不显示是一层；**服务端再拒一次是另一层** ——
  // 因为界面上的隐藏永远不是权限。
  const src = readFileSync(new URL('../src/handler.js', import.meta.url), 'utf8')
  const at = src.indexOf("path === '/identity/regenerate'")
  assert.ok(at > 0, '没有换 hostId 的端点')
  const block = src.slice(at, at + 400)
  assert.match(block, /isClientPage\(req\)/, '没有拒绝客户端页面')
  assert.match(block, /HOST_PAGE_ONLY/, '没有明确的拒绝码')
})

test('面板知道自己是什么页面', () => {
  const src = readFileSync(new URL('../src/handler.js', import.meta.url), 'utf8')
  assert.match(src, /pageKind: isClientPage\(req\) \? 'client' : 'host'/, '面板没有按来源区分')
  assert.match(src, /PAGE_KIND/, '没有把身份交给页面脚本')
})

test('**hostId 在底部，与「重新生成」同一块**', () => {
  // 2026-12-05 她定的：「底部是个好主意，但同时 hostId 的显示也要挪过去」
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /function renderIdentity/, '没有身份块')
    // 客户端页面上不渲染按钮
    assert.match(html, /PAGE_KIND !== 'host'/, '没有按页面身份隐藏按钮')
    // 浮窗说明会作废钥匙，但不要求授权
    assert.match(html, /重新生成身份？/, '没有确认浮窗')
  })
})

test('**String.raw 里不许有反引号** —— 它会提前闭包整段模板', () => {
  // 今天踩了六次，每次报错都指向一句中文，看着完全不像这个问题。
  const src = readFileSync(new URL('../src/handler.js', import.meta.url), 'utf8')
  const m = /const PANEL_SCRIPT = String\.raw`([\s\S]*?)\n`/.exec(src)
  assert.ok(m !== null, '没找到 PANEL_SCRIPT')
  assert.equal(m[1].includes('`'), false, '面板脚本里有反引号 —— 会提前闭包')
})

test('**面板脚本里每个被调用的函数都存在** —— 悬空引用会打断整个流程', () => {
  // 2026-12-05 实机踩到：删掉 renderServer 之后，`/* 1 */refresh()` 里
  // 还留着一处调用 → ReferenceError → **refresh 中断** →
  // 绑定按钮所在的那块没被显示出来 →「绑定按钮哪儿去了」。
  //
  // 一个悬空引用，连带把整条初始化打断。所以钉一条：
  // 面板脚本里 `xxx(` 这种调用，如果 xxx 是本文件里定义的函数名，
  // 那它必须还在；而**被删掉的那些不许再被调用**。
  const src = readFileSync(new URL('../src/handler.js', import.meta.url), 'utf8')
  const m = /const PANEL_SCRIPT = String\.raw`([\s\S]*?)\n`/.exec(src)
  assert.ok(m !== null, '没找到 PANEL_SCRIPT')
  const script = m[1]
  // 已知被删掉的标识符 —— 不许再出现
  for (const gone of ['renderServer(', 'renderServerForm(', 'serverBlock']) {
    assert.equal(script.includes(gone), false, '面板脚本里还引用着已删除的 ' + gone)
  }
})

test('**「连接中继」按"能不能连"显示，不按"当前是否连着"**', () => {
  // 2026-12-05 实机踩到：绑定完成后（active、未连接）**看不到连接按钮**。
  //
  // 原因：它挂在 action === 'disconnect' 分支里，而那个分支只在已经连着时进得去。
  // 而连接是每把钥匙的能力，不是"当前是否在用"的附属。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    // **按 active 判断，且再按「有没有地址」分流**
    assert.match(html, /if \(item\.status === 'active'\)/, '没有按 active 判断')
    assert.match(html, /actions\.appendChild\(connectButton\(item\)\)/, '没有生成连接按钮')
  })
})

test('**绑定时把中继地址写进凭据** —— 否则那一条会显示「未记录中继」', () => {
  const src = readFileSync(new URL('../src/bind-api.js', import.meta.url), 'utf8')
  const at = src.indexOf('this.credentials.put({')
  assert.ok(at > 0, '没找到 put')
  const block = src.slice(at, at + 2000)
  assert.match(block, /serverOrigin: session\.server/, '绑定时没有写入中继地址')
})

test('**钥匙的表示名是主机名，不是 hostId**', () => {
  // 2026-12-05 实机：钥匙里显示的是 `ddb82700-0962-…` 一串 UUID，
  // 人认不出是哪台机器。
  //
  // 原因：hostNameForLabel 读 `#hostName` —— 那个元素以前装主机名，
  // 被我挪到底部之后装的是 **hostId**。
  //
  // 而中继域名不用放进来：RP ID 那一行浏览器本来就会显示。
  const src = readFileSync(new URL('../src/handler.js', import.meta.url), 'utf8')
  const at = src.indexOf('function hostNameForLabel()')
  assert.ok(at > 0, '没找到 hostNameForLabel')
  const block = src.slice(at, at + 900)
  assert.match(block, /HOST_NAME/, '没有取主机名')
  assert.equal(/getElementById\('hostName'\)/.test(block), false, '还在读那个装着 hostId 的元素')
})

test('**没有记录中继的凭据不给连接按钮，而是明说连不上**', () => {
  // 2026-12-06 实机：一条历史凭据（serverOrigin 为空）点了「连接中继」**毫无反应** ——
  // 因为 connect/begin 取不到地址，返回不了跳转地址。
  //
  // "点了没反应"是最难查的一种表现。所以那种情况不给按钮，给一句话。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /if \(item\.serverOrigin\)/, '没有按"有没有地址"分流')
    assert.match(html, /请作废后重新绑定/, '没有说明该怎么办')
  })
})

test('**绑定会话里要存中继地址** —— 否则 put 时取到 undefined', () => {
  // 2026-12-06 实机：新绑定的凭据照样显示「(未记录中继)」。
  //
  // 上一版在 put() 里写了 `serverOrigin: session.server`，
  // 而 **session 里从来没存过 server** —— 「写了但不生效」。
  const src = readFileSync(new URL('../src/bind-api.js', import.meta.url), 'utf8')
  const at = src.indexOf('const session = this.sessions.create({')
  assert.ok(at > 0, '没找到会话创建')
  const block = src.slice(at, at + 2000)
  assert.match(block, /server: new URL\(base\)\.origin/, '会话里存的不是 origin')
  // 而 put 要真的从会话里取
  const putAt = src.indexOf('this.credentials.put({')
  assert.match(src.slice(putAt, putAt + 700), /serverOrigin: session\.server/, 'put 没有写 serverOrigin')
})

test('**列表项允许换行，按钮与文字都不许被挤成竖条**', () => {
  // 2026-12-06 实机：UUID 被挤成一列单字，「作废」两个字竖着排。
  //
  // 原因：li 是 flex 且不换行，那一行长说明用 flex-basis:100% 下不去，
  // 于是它和 UUID、按钮抢同一行的空间。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /li \{ display:flex; flex-wrap:wrap/, 'li 不许换行')
    assert.match(html, /li > button \{ flex:0 0 auto \}/, '按钮没有锁住宽度')
    assert.match(html, /overflow-wrap:anywhere/, '长标识不能断行')
  })
})

test('**凭据里存的是中继 origin，不是跳转地址**', () => {
  // 2026-12-06 实机：记录成 `https://dsh.g41.moe/api/webauthn/bind/page`，
  // 而 beginConnect 在后面再接 `/api/webauthn/login/page` —— 于是拼成
  //     /api/webauthn/bind/page/api/webauthn/login/page → NOT_IMPLEMENTED
  //
  // **凭据记的是「这台中继是谁」，不是「跳转地址」。**
  const src = readFileSync(new URL('../src/bind-api.js', import.meta.url), 'utf8')
  const at = src.indexOf('this.credentials.put({')
  assert.match(src.slice(at, at + 900), /serverOrigin: session\.server/, 'put 没写 serverOrigin')
  assert.match(src, /server: new URL\(base\)\.origin/, 'session 里存的不是 origin')
})

test('**列表里只显示中继的域名**，不显示完整 URL', () => {
  // 2026-12-06 她说的：`https://dsh.g41.moe/api/webauthn/bind/page`
  // 只需要显示为 `dsh.g41.moe`。
  //
  // **显示是显示，存储是存储** —— 完整值仍留在数据里。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /function relayHostOf/, '没有取主机名的函数')
    assert.match(html, /relayHostOf\(item\.serverOrigin\)/, '列表没有用主机名显示')
  })
})

test('**读取时统一取 origin** —— 老数据带路径也能用', () => {
  // 有一版把完整跳转地址存进了这个字段，于是 beginConnect 在那后面
  // 再接登录路径 → 拼两遍 → NOT_IMPLEMENTED。
  //
  // 读取时一律取 origin：新数据本来就是，老数据被这一步修正。
  const src = readFileSync(new URL('../src/admin-api.js', import.meta.url), 'utf8')
  const at = src.indexOf("const raw = entry.serverOrigin")
  assert.ok(at > 0, '没有统一取 origin')
  assert.match(src.slice(at, at + 400), /new URL\(raw\)\.origin/, '没有取 origin')
})

test('**回跳处理必须真的被调用** —— 定义了没人调等于没有', () => {
  // 2026-12-06 实机：连接中继跳回来之后**页面一动不动**。
  //
  // 而 `handleConnectReturn` 早就写好了 —— **从来没人调用它**。
  //
  // 这是当天第三次「写了但不生效」：put 写了而 session 没存、
  // 传了 server 而 create 不收、函数写好了而没人调。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    // 定义在，调用也在
    assert.match(html, /async function handleConnectReturn/, '没有定义回跳处理')
    assert.match(html, /await handleConnectReturn\(\)/, '回跳处理没被调用')
  })
})

test('**有「导出诊断信息」入口** —— 她不方便开控制台', () => {
  // 2026-12-06 她提的：页面上要有一个导出调试信息的按钮。
  //
  // 它导出的东西包括**最近的请求记录** —— 那才是我要的
  // 「哪个端点返回了什么码」。
  //
  // **记录里没有 body**：attestation 之类的敏感东西不该出现在
  // 一份会被复制粘贴的文本里。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /function openDiagnostics/, '没有诊断浮窗')
    assert.match(html, /导出诊断信息/, '没有入口按钮')
    assert.match(html, /RECENT_CALLS/, '没有请求记录')
    // 记录只看路径与码，不记 body
    assert.match(html, /entry\.code = data\.code/, '没有记错误码')
  })
})

test('**响应非 JSON 时不要抛「Unexpected end of JSON input」**', () => {
  // 那个报错会掩盖真正的原因：502 的 HTML 错误页、空响应体……
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /NON_JSON_RESPONSE/, '没有区分「非 JSON 响应」')
    assert.match(html, /await res\.text\(\)/, '还是直接 res.json()')
  })
})

test('**连接失败时也要刷新列表** —— 否则界面停在「没有绑定任何设备」', () => {
  // 2026-12-06 诊断里看得很清楚：那一次 refresh 的 `GET devices`
  // **根本没发出** —— 因为失败那条路直接 return 了。
  //
  // 于是界面停在「没有绑定任何设备」，而凭据其实还在。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    const at = html.indexOf('async function handleConnectReturn')
    const block = html.slice(at, at + 1600)
    // 刷新在 try/catch **之外**
    const catchAt = block.indexOf('} catch (e) {')
    const refreshAt = block.indexOf('await refresh()')
    assert.ok(refreshAt > catchAt, '刷新仍在 catch 之内或之前就 return 了')
  })
})

test('**host 不再自己验这次 assertion** —— 验它的是中继', () => {
  // 2026-12-06：options 由中继出，所以 assertion 里的 challenge 是中继的，
  // host 的挑战池里没有它 →
  //     INVALID_CHALLENGE, detail="unknown_challenge"
  //
  // 也就是说 host 不该再验一遍：它把 assertion 交给中继，
  // 「这把钥匙属于这台机器」由下一跳的 devices/grant 保证。
  const src = readFileSync(new URL('../src/admin-api.js', import.meta.url), 'utf8')
  const at = src.indexOf('async completeConnect(')
  const block = src.slice(at, at + 2000)
  // **跳过注释**：解释里正写着 passkey.finishLogin。这个坑今天踩了三次。
  const code = block.split('\n').filter((l) => !l.trim().startsWith('//') && !l.trim().startsWith('*')).join('\n')
  assert.equal(/passkey\.finishLogin/.test(code), false, 'completeConnect 仍在自验')
  assert.match(block, /assertion: credential/, '没有把 assertion 交给中继')
})

test('**「已登记」是个可见状态，且配得上一个撤回办法**', () => {
  // 2026-12-07 她说的：连接成功之后界面没有任何标识，也没有断开选项。
  //
  // 根子是把「登记」和「连接」混了：登记是一次性动作，做完没有持续状态，
  // 所以它不在 activeCredentials 里 —— 而界面上就该有别的说法。
  //
  // 她定的是 B+C：
  //     B  界面说清「已登记」，而「断开」留给真正的连接
  //     C  撤回是独立的「注销登记」，不是「断开」
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /item\.registered === true/, '没有把已登记显示出来')
    assert.match(html, /已在中继登记/, '没有那句说明')
    assert.match(html, /注销登记/, '没有撤回的办法')
  })
})


test('**「连接中继」旁边能勾自动登录，且勾的选择会传下去**', () => {
  // 2026-12-07 她说的：该测试自动登录了。
  //
  // 原来那个勾选框只出现在「启用」那一行 —— 而从「连接中继」进去的人
  // **根本没机会选**，于是永远不持久，而中继的能力表明明写着支持。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    const at = html.indexOf('function connectButton(')
    const block = html.slice(at, at + 2200)
    assert.match(block, /自动登录/, '连接按钮旁边没有自动登录')
    assert.match(block, /serverAutoLoginAvailable/, '没有按中继能力决定能不能勾')
    // 勾的选择要一路传到 complete
    assert.match(html, /remember: remainingRemember === true/, '勾的选择没传到 complete')
  })
})

test('**信息占一整行，动作挪到它下面**', () => {
  // 2026-12-07 她说的：按钮放在信息下方单独一行，功能相近的并列。
  //
  // 原来按钮和信息挤在同一个 flex 行里 —— 窄屏上互相压，
  // 之前 UUID 被挤成竖条就是这个原因。
  const deps = makeDeps()
  const res = fakeRes()
  return handle(fakeReq({ method: 'GET', url: '/api/webauthn/panel' }), res, deps).then(() => {
    const html = res.captured.body
    assert.match(html, /grow\.style\.flexBasis = '100%'/, '信息没有占满一行')
    assert.match(html, /var actions = document\.createElement\('div'\)/, '没有动作容器')
    assert.match(html, /actions\.style\.cssText = 'flex-basis:100%;display:flex/, '动作容器不是独立一行')
    assert.match(html, /li\.appendChild\(actions\)/, '动作容器没挂上去')
  })
})
