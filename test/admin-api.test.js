/**
 * 单元测试：管理 API 的五条规则。
 *
 * 它决定界面上哪些按钮能点。**而它错的方向只有一个：让用户点了不该点的东西**
 * —— 那往往是不可逆的。所以每条「本该拒绝」的都要单独测。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AdminApi } from '../src/admin-api.js'
import { BindApi } from '../src/bind-api.js'
import { BindingSessions } from '../src/binding-sessions.js'
import { HostCredentialStore } from '.././src/host-credentials.js'
import { ActiveCredentials } from '.././src/account-tokens.js'

const HOST_ID = '01JGXQ000000000000000000AA'

/** 造一把已启用的凭据，绑在指定中继上（2026-12-05：地址随凭据走）。 */
function seedActive(credentials, origin = 'https://relay.test') {
  credentials.put({
    credentialId: 'cred-1', publicKey: 'pk', hostId: 'h', userName: 'u',
    status: 'active', serverOrigin: origin,
  })
  return 'cred-1'
}

function make(overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'admin-'))
  const credentials = new HostCredentialStore(join(dir, 'creds.json'))
  const activeCredentials = new ActiveCredentials()
  // 真的 BindApi —— 服务器地址校验住在它里面，传 undefined 测到的只是「没启用」。
  const fakePasskey = {
    async beginRegistration({ rpID }) {
      // **把传入的 rpID 反映到 options 里** —— 否则测不到
      // 「rp.id 从哪来」这件事，而那正是这条测试要抓的。
      return { options: { challenge: 'CHAL', rp: { id: rpID } }, userHandle: 'UH' }
    },
    async finishRegistration() { return { ok: true, credentialId: 'n', publicKey: 'p' } },
    async beginLogin() {
      // 登录 options：挑战 + 空的 allowCredentials（可发现凭据）。
      return { options: { challenge: 'LOGIN-CHAL', rpId: 'relay.test', allowCredentials: [], userVerification: 'preferred' } }
    },
    async finishLogin() { return { ok: true, credentialId: 'x' } },
  }
  const bindApi = new BindApi({
    sessions: new BindingSessions(),
    credentials,
    hostId: HOST_ID,
    // **不设 bindBaseUrl**（2026-12-02）：生产上那个默认值已经拿掉了，
    // 测试若还给一份，就会测出一个生产上不存在的兜底。
    bindBaseUrl: overrides.bindBaseUrl,
    allowedServers: overrides.allowedServers ?? [],
    passkey: fakePasskey,
  })
  // **passkey 也传进去**：连接中继要 host 自己验 assertion。
  const api = new AdminApi({ credentials, activeCredentials, hostId: HOST_ID, bindApi, passkey: fakePasskey, fetchImpl: overrides.fetchImpl })
  return { api, credentials, activeCredentials }
}

const fakeSocket = () => ({ close() { this.closed = true }, closed: false })

function seed(credentials, id, name = '设备') {
  credentials.put({ credentialId: id, publicKey: 'pk', name, hostId: HOST_ID, userName: HOST_ID })
  // **默认就是「已启用」**：这些测试都在测已激活设备的行为，
  // 待激活那一档由 test/handler.test.js 专门覆盖。
  credentials.activate(id)
  return id
}

test('列表把正在使用的排最前', () => {
  const { api, credentials, activeCredentials } = make()
  seed(credentials, 'a', '甲')
  seed(credentials, 'b', '乙')
  seed(credentials, 'c', '丙')
  activeCredentials.attach('b', 'device-b', fakeSocket())

  const list = api.list()
  assert.equal(list[0].credentialId, 'b')
  assert.equal(list[0].active, true)
  // 其余保持原有顺序
  assert.deepEqual(list.slice(1).map((x) => x.credentialId), ['a', 'c'])
})

test('每行只有一个动作：当前是断开，其余是作废', () => {
  const { api, credentials, activeCredentials } = make()
  seed(credentials, 'a')
  seed(credentials, 'b')
  // **2026-11-28 起新绑定是「待激活」，必须先启用** —— 否则动作是 activate。
  // 这条测试测的是「已启用的设备」那一档，所以先把它推过去。
  credentials.activate('a')
  credentials.activate('b')
  activeCredentials.attach('a', 'd', fakeSocket())

  const list = api.list()
  assert.equal(list.find((x) => x.credentialId === 'a').action, 'disconnect')
  assert.equal(list.find((x) => x.credentialId === 'b').action, 'revoke')
})

test('作废：正在使用的拒绝，并告诉用户下一步做什么', () => {
  const { api, credentials, activeCredentials } = make()
  seed(credentials, 'a')
  activeCredentials.attach('a', 'd', fakeSocket())

  const result = api.revoke('a')
  assert.equal(result.ok, false)
  assert.equal(result.code, 'IN_USE')
  // **只说「不行」是不够的** —— 用户要的是「那我该怎么做」。
  assert.match(result.hint, /先断开/)
  // 而且真的没被删掉
  assert.ok(credentials.get('a'))
})

test('作废：没在用的可以删，并返回「去钥匙里删哪一条」', () => {
  const { api, credentials } = make()
  seed(credentials, 'a')
  const result = api.revoke('a')
  assert.equal(result.ok, true)
  assert.equal(credentials.get('a'), undefined)
  assert.equal(result.revocation.userName, HOST_ID)
})

test('作废不存在的凭据返回 UNKNOWN_CREDENTIAL', () => {
  const { api } = make()
  assert.equal(api.revoke('nope').code, 'UNKNOWN_CREDENTIAL')
})

test('断开：正在使用的能断，且凭据保留', () => {
  const { api, credentials, activeCredentials } = make()
  seed(credentials, 'a')
  const sock = fakeSocket()
  activeCredentials.attach('a', 'd', sock)

  const result = api.disconnect('a')
  assert.equal(result.ok, true)
  assert.equal(result.closed, 1)
  assert.equal(sock.closed, true)
  // **凭据保留** —— 这是断开与作废的全部区别。
  assert.ok(credentials.get('a'), '断开不该删掉凭据')
})

test('断开：没连接时拒绝 —— 那不是一个有效的动作', () => {
  const { api, credentials } = make()
  seed(credentials, 'a')
  const result = api.disconnect('a')
  assert.equal(result.ok, false)
  assert.equal(result.code, 'NOT_CONNECTED')
})

test('改名：正在使用时只读', () => {
  const { api, credentials, activeCredentials } = make()
  seed(credentials, 'a', '原名')
  activeCredentials.attach('a', 'd', fakeSocket())
  const result = api.rename('a', '新名')
  assert.equal(result.ok, false)
  assert.equal(result.code, 'IN_USE')
  assert.equal(credentials.get('a').name, '原名')
})

test('改名：没在用时可以改，且改掉的是同一台设备', () => {
  const { api, credentials } = make()
  seed(credentials, 'a', '原名')
  const before = credentials.get('a')
  const result = api.rename('a', '  新名  ')
  assert.equal(result.ok, true)
  const after = credentials.get('a')
  assert.equal(after.name, '新名', '两端空格该被剪掉')
  // **改名不是重绑**：绑定时间与票据版本都不能变。
  assert.equal(after.boundAt, before.boundAt)
  assert.equal(after.ticketVersion, before.ticketVersion)
})

test('改名：空名字拒绝', () => {
  const { api, credentials } = make()
  seed(credentials, 'a')
  assert.equal(api.rename('a', '   ').code, 'INVALID_NAME')
  assert.equal(api.rename('a', 123).code, 'INVALID_NAME')
})

test('没有 bindApi 时，发起绑定被拒而不是崩', async () => {
  // **这条要一个没有 bindApi 的实例** —— make() 现在带了一个。
  const dir = mkdtempSync(join(tmpdir(), 'admin-'))
  const api = new AdminApi({
    credentials: new HostCredentialStore(join(dir, 'creds.json')),
    activeCredentials: new ActiveCredentials(),
    hostId: HOST_ID,
  })
  const result = await api.startBinding({ returnUrl: 'http://localhost:8625/admin', requestOrigin: 'http://localhost:8625' })
  assert.equal(result.ok, false)
  // **顺序变了**：先查「服务器设过没有」，再查「绑定有没有启用」。
  // 前者更靠前，因为它是最先必须满足的前提。
  assert.equal(result.code, 'SERVER_NOT_SET')
})

test('空库的列表是空数组，不是 undefined', () => {
  const { api } = make()
  assert.deepEqual(api.list(), [])
})

// ── 服务器地址由发起者指定（2026-11-28 她定的）───────────────────

test('**没设过服务器就不许绑** —— 插件不替用户假定任何一台', async () => {
  const { api } = make()
  const result = await api.startBinding({ returnUrl: 'http://localhost:8625/admin', requestOrigin: 'http://localhost:8625' })
  // 2026-11-28 改：原来会退回配置里的默认地址，那等于替用户做主。
  assert.equal(result.ok, false)
  assert.equal(result.code, 'SERVER_NOT_SET')
})

test('设过服务器之后用记住的那台', async () => {
  const { api } = make()
  api.rememberVerifiedServer('https://relay.test')
  const result = await api.startBinding({ returnUrl: 'http://localhost:8625/admin', requestOrigin: 'http://localhost:8625' })
  assert.equal(result.ok, true)
  assert.match(result.redirectUrl, /^https:\/\/relay\.test\/api\/webauthn\/bind\/page/)
})

test('拒绝 http 的服务器 —— 那里 WebAuthn 根本不可用', async () => {
  const { api } = make({ allowedServers: ['http://insecure.test'] })
  const result = await api.startBinding({
    returnUrl: 'http://localhost:8625/admin',
    serverUrl: 'http://insecure.test',
    requestOrigin: 'http://localhost:8625',
  })
  // **安全上下文是硬要求**：http 下 navigator.credentials 直接不存在，
  // 而那个报错完全看不出原因。宁可在这一步就拒。
  assert.equal(result.ok, false)
  assert.equal(result.code, 'SERVER_NOT_ALLOWED')
})

test('白名单里的服务器可以用 —— 同一把钥匙能绑多台', async () => {
  const { api } = make({ allowedServers: ['https://other.test', 'https://third.test'] })
  for (const serverUrl of ['https://other.test', 'https://third.test']) {
    const result = await api.startBinding({ returnUrl: 'http://localhost:8625/admin', serverUrl, requestOrigin: 'http://localhost:8625' })
    assert.equal(result.ok, true, serverUrl)
    assert.match(result.redirectUrl, new RegExp('^' + serverUrl.replace('.', '\\.')))
  }
  // **每台是不同的 rpID** —— resident key 里各占一条，互不干扰。
})

test('不在白名单里的服务器被拒，且不静默改用配置那台', async () => {
  const { api } = make({ allowedServers: ['https://other.test'] })
  const result = await api.startBinding({
    returnUrl: 'http://localhost:8625/admin',
    serverUrl: 'https://evil.test',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'SERVER_NOT_ALLOWED')
  // **静默改用默认那台会很糟**：用户以为绑到了 A，实际绑到了 B。
  assert.equal(result.redirectUrl, undefined)
})

test('带凭据的服务器 URL 被拒', async () => {
  const { api } = make({ allowedServers: ['https://user:pass@evil.test'] })
  const result = await api.startBinding({
    returnUrl: 'http://localhost:8625/admin',
    serverUrl: 'https://user:pass@evil.test',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.code, 'SERVER_NOT_ALLOWED')
})

// ── 中继设置的保存与探测（2026-11-28）─────────────────────────

test('探测：地址不合法（http）被拒', async () => {
  const { api } = make()
  const result = await api.probeServer('http://insecure.test')
  // **http 一律拒**：绑定页要在安全上下文里跑 WebAuthn。
  assert.equal(result.ok, false)
  assert.equal(result.code, 'INVALID_URL')
})

test('探测：没写协议时自动补 https', async () => {
  const { api } = make({ fetchImpl: async (url) => ({ ok: true, url }) })
  const result = await api.probeServer('dsh.example.com')
  // 用户会填 `dsh.example.com` 而 new URL 会抛 —— 替他补协议才对。
  assert.equal(result.ok, true)
  assert.equal(result.server, 'https://dsh.example.com')
})

test('探测：服务不在时给 UNREACHABLE，不是崩掉', async () => {
  const { api } = make({ fetchImpl: async () => { throw new Error('ECONNREFUSED') } })
  const result = await api.probeServer('https://down.example')
  assert.equal(result.ok, false)
  assert.equal(result.code, 'UNREACHABLE')
})

test('探测：返回非 200 时不算 DSH 服务器', async () => {
  const { api } = make({ fetchImpl: async () => ({ ok: false, status: 404 }) })
  const result = await api.probeServer('https://not-dsh.example')
  assert.equal(result.ok, false)
  assert.equal(result.code, 'NOT_A_DSH_SERVER')
})

test('保存后 currentServer 读得到，重启也还在', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'srv-'))
  const path = join(dir, 'creds.json')
  const creds = new HostCredentialStore(path)
  const api = new AdminApi({ credentials: creds, activeCredentials: new ActiveCredentials(), hostId: HOST_ID })
  api.rememberVerifiedServer('https://relay.test')
  assert.equal(api.currentServer().origin, 'https://relay.test')
  // **落盘**：重启后还在，否则用户每次开机都要重设。
  const reloaded = new HostCredentialStore(path)
  assert.equal(reloaded.getServer().origin, 'https://relay.test')
})

test('没设过服务器时 currentServer 是 null', () => {
  const { api } = make()
  assert.equal(api.currentServer(), null)
})

// ── returnUrl：同源判据（2026-11-28 她定的）────────────────────

test('returnUrl 与请求同源时放行 —— 局域网域名也行了', async () => {
  const { api } = make()
  api.rememberVerifiedServer('https://relay.test')
  // 用户在手机上用 harukax.lan 打开面板，跳回同一个地址就该允许。
  const result = await api.startBinding({
    returnUrl: 'http://harukax.lan:8625/api/webauthn/panel',
    requestOrigin: 'http://harukax.lan:8625',
  })
  assert.equal(result.ok, true)
})

test('returnUrl 指向别处时拒 —— 那才是开放重定向', async () => {
  const { api } = make()
  api.rememberVerifiedServer('https://relay.test')
  const result = await api.startBinding({
    returnUrl: 'https://evil.example/steal',
    requestOrigin: 'http://harukax.lan:8625',
  })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'RETURN_URL_NOT_ALLOWED')
})

test('同主机不同端口也算不同源', async () => {
  const { api } = make()
  api.rememberVerifiedServer('https://relay.test')
  const result = await api.startBinding({
    returnUrl: 'http://harukax.lan:9999/x',
    requestOrigin: 'http://harukax.lan:8625',
  })
  assert.equal(result.code, 'RETURN_URL_NOT_ALLOWED')
})

test('没有 requestOrigin 时一律拒 —— 没有可比的基准', async () => {
  const { api } = make()
  api.rememberVerifiedServer('https://relay.test')
  const result = await api.startBinding({ returnUrl: 'http://localhost:8625/admin' })
  assert.equal(result.code, 'RETURN_URL_NOT_ALLOWED')
})

test('rp.id 用中继域名的 hostname，不是面板的域名', async () => {
  // 2026-11-28 实机踩到：面板在 harukax.lan，绑定页在 dsh.g41.moe，
  // 而 options.rp.id 用了配置里的 harukax.lan —— 浏览器直接
  // "not a registrable domain suffix"。
  const { api } = make()
  api.rememberVerifiedServer('https://dsh.g41.moe')
  const result = await api.startBinding({
    returnUrl: 'http://harukax.lan:8625/api/webauthn/panel',
    requestOrigin: 'http://harukax.lan:8625',
  })
  assert.equal(result.ok, true)
  // **绑定页在那个域名下**，所以 rp.id 必须是它。
  assert.equal(result.options.rp.id, 'dsh.g41.moe')
})

test('expectedOrigin 也从中继地址取 —— 与 rp.id 同源', async () => {
  // 2026-11-28 第二次踩：只改了 rp.id，没改 expectedOrigin，
  // 于是钥匙里存下了记录而 host 验不过（VERIFICATION_FAILED）。
  const { api } = make()
  api.rememberVerifiedServer('https://dsh.g41.moe')
  let seen = null
  api.bindApi.passkey = {
    async beginRegistration({ rpID, origin }) {
      seen = { rpID, origin }
      return { options: { challenge: 'CHAL', rp: { id: rpID } }, userHandle: 'UH' }
    },
  }
  await api.startBinding({
    returnUrl: 'http://harukax.lan:8625/api/webauthn/panel',
    requestOrigin: 'http://harukax.lan:8625',
  })
  // **两者必须说的是同一件事**：绑定发生在哪个网站。
  assert.equal(seen.rpID, 'dsh.g41.moe')
  assert.equal(seen.origin, 'https://dsh.g41.moe')
})

test('excludeCredentials 来自 host 凭据库，不是 PasskeyService 的内存表', async () => {
  // 2026-11-28：原来读 this.credentials（进程重启就空），
  // 于是同一把钥匙能被反复注册 —— 而设计明确说要排除。
  const { api, credentials } = make()
  api.rememberVerifiedServer('https://dsh.g41.moe')
  credentials.put({ credentialId: 'already-bound', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID, transports: ['usb'] })

  let seen = null
  api.bindApi.passkey = {
    async beginRegistration({ excludeCredentials }) {
      seen = excludeCredentials
      return { options: { challenge: 'C', rp: { id: 'dsh.g41.moe' } }, userHandle: 'U' }
    },
  }
  await api.startBinding({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
  })
  assert.deepEqual(seen, [{ id: 'already-bound', transports: ['usb'] }])
})

test('finishRegistration 的输出不引用 begin 作用域的变量', () => {
  // 2026-11-28 实机：`ReferenceError: accountName is not defined`
  // —— 我改 beginRegistration 时把那个变量留在了它的作用域里，
  // 而 finishRegistration 还在引用它。
  //
  // **这个错误一路走到 INTERNAL 才暴露**，前面几次失败都卡在更早的地方，
  // 所以它藏了整整一个晚上。
  const src = readFileSync(new URL('../src/passkey.js', import.meta.url), 'utf8')
  const finishStart = src.indexOf('async finishRegistration')
  const finishBody = src.slice(finishStart, src.indexOf('async beginLogin'))
  // **跳过注释**：那段注释里正写着「不再用 accountName」这句话本身。
  // 判据要盯代码，不盯解释代码的文字。
  const code = finishBody
    .split('\n')
    .filter((line) => !line.trim().startsWith('//') && !line.trim().startsWith('*'))
    .join('\n')
  assert.ok(!code.includes('accountName'), 'finishRegistration 里还在用 accountName')
})

// ── 连接中继 ───────────────────────────────────────────────────

test('没有记住中继地址 → SERVER_NOT_SET', async () => {
  const { api } = make()
  const result = await api.relayRegisterGrant({ relayToken: 'tok' })
  // **插件不替用户假定任何一台中继**。
  assert.equal(result.ok, false)
  assert.equal(result.code, 'SERVER_NOT_SET')
})

test('中继的 403 原样带回来 —— 「密码登录说不清哪台机器」', async () => {
  const { api, credentials } = make()
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  globalThis.fetch = async () => ({
    ok: false, status: 403,
    async text() { return JSON.stringify({ error: { code: 'CREDENTIAL_REQUIRED' } }) },
  })
  const result = await api.relayRegisterGrant({ relayToken: 'tok' })
  // **错误码要能一路传到底**：403 与 404 的处置完全不同。
  assert.equal(result.ok, false)
  assert.equal(result.code, 'CREDENTIAL_REQUIRED')
})

test('登记成功 → 设备 token 存进凭据库', async () => {
  const { api, credentials } = make()
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  globalThis.fetch = async () => ({
    ok: true, status: 200,
    async text() { return JSON.stringify({ accessToken: 'dev-token', refreshToken: 'r' }) },
  })
  const result = await api.relayRegister({ relayToken: 'tok', hostId: 'h1', identityKey: 'K'.repeat(43) })
  assert.equal(result.ok, true)
  // **存进去才是真的完成** —— dialer 从凭据库读，于是自动开始拨号。
  assert.equal(credentials.getDeviceToken(), 'dev-token')
})

// ── 连接中继：begin / complete ─────────────────────────────────

test('beginConnect：指向登录页，options 在 fragment 里', async () => {
  const { api, credentials } = make()
  // **地址随凭据走**（2026-12-05）：造一把绑在 relay.test 上的已启用钥匙。
  seedActive(credentials, 'https://relay.test')
  const result = await api.beginConnect({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.ok, true)
  // **指向那张纯静态页**，而不是 /auth/passkey/start（那页要过中继）。
  assert.match(result.url, /\/api\/webauthn\/login\/page#/)
  // **不再有 m 参数** —— 那正是这个拆分要消掉的东西。
  assert.equal(result.url.includes('m=get'), false, '还在用 m 参数选分支')
  assert.match(result.url, /o=/)
  // **pendingId 在 fragment 里** —— 中继看不到它。
  assert.match(result.url, /p=/)
})

test('凭据上没有中继地址 → beginConnect 拒绝', async () => {
  const { api, credentials } = make()
  // 有凭据，但它没有记录中继（历史凭据）。
  credentials.put({ credentialId: 'cred-1', publicKey: 'pk', hostId: 'h', userName: 'u', status: 'active' })
  const result = await api.beginConnect({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'SERVER_NOT_SET')
})

test('跨源的 returnUrl 被拒 —— 别把 assertion 送到别处', async () => {
  const { api, credentials } = make()
  seedActive(credentials, 'https://relay.test')
  const result = await api.beginConnect({
    returnUrl: 'https://evil.test/steal',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'RETURN_URL_NOT_ALLOWED')
})

test('completeConnect：不认识的 pendingId 直接拒', async () => {
  const { api } = make()
  const result = await api.completeConnect({ pendingId: 'nope', credential: {} })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'UNKNOWN_PENDING')
})

// ── 启用：先中继登录，成功才本地激活 ──────────────────────────

test('中继登录失败 → **本地状态一个字不改**', async () => {
  const { api, credentials } = make()
  const id = credentials.put({ credentialId: 'c1', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  // 它还是 pending
  assert.equal(credentials.get('c1').status, 'pending')

  const result = await api.activate('c1', { relayLogin: async () => ({ ok: false, code: 'RELAY_DOWN' }) })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'RELAY_DOWN')
  // **保持 pending**：否则会出现「看起来启用了但连不上」，
  // 而那时用户看到一个 active 的设备却怎么都连不上。
  assert.equal(credentials.get('c1').status, 'pending')
  void id
})

test('中继登录成功才激活', async () => {
  const { api, credentials } = make()
  credentials.put({ credentialId: 'c1', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  const result = await api.activate('c1', { relayLogin: async () => ({ ok: true }) })
  assert.equal(result.ok, true)
  assert.equal(credentials.get('c1').status, 'active')
})

test('不传 relayLogin → 跳过中继（离线与测试场景）', async () => {
  const { api, credentials } = make()
  credentials.put({ credentialId: 'c1', publicKey: 'pk', hostId: HOST_ID, userName: HOST_ID })
  const result = await api.activate('c1')
  assert.equal(result.ok, true)
  assert.equal(result.relay.skipped, true)
})

// ── 自动登录：勾了但存不住时必须说 ─────────────────────────────

test('中继说没存下来 → 明确交出去，不静默', async () => {
  const { api, credentials } = make()
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  globalThis.fetch = async () => ({
    ok: true, status: 200,
    // **中继说「我没存」** —— 用户勾了自动登录，而设施没开。
    async text() { return JSON.stringify({ accessToken: 'dev-token', refreshToken: 'r', sessionPersisted: false }) },
  })
  const result = await api.relayRegister({
    relayToken: 'tok', hostId: 'h1', identityKey: 'K'.repeat(43), remember: true,
  })
  assert.equal(result.ok, true)
  // **不静默**：那是「看起来生效了，实际没有」的最坏失败。
  assert.equal(result.sessionPersisted, false)
})

test('中继说存下来了 → 如实转达', async () => {
  const { api, credentials } = make()
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  globalThis.fetch = async () => ({
    ok: true, status: 200,
    async text() { return JSON.stringify({ accessToken: 'dev-token', refreshToken: 'r', sessionPersisted: true }) },
  })
  const result = await api.relayRegister({
    relayToken: 'tok', hostId: 'h1', identityKey: 'K'.repeat(43), remember: true,
  })
  assert.equal(result.sessionPersisted, true)
})

test('remember 一路传到请求体里 —— 中途丢掉等于用户没勾', async () => {
  const { api, credentials } = make()
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  let sentBody
  globalThis.fetch = async (_url, init) => {
    sentBody = JSON.parse(init.body)
    return { ok: true, status: 200, async text() { return JSON.stringify({ accessToken: 't', refreshToken: 'r' }) } }
  }
  await api.relayRegister({ relayToken: 'tok', hostId: 'h1', identityKey: 'K'.repeat(43), remember: true })
  assert.equal(sentBody.remember, true)

  await api.relayRegister({ relayToken: 'tok', hostId: 'h1', identityKey: 'K'.repeat(43) })
  assert.equal(sentBody.remember, false, '没勾时也带了 remember: true')
})

test('**匿名入口不传 serverUrl 时，用记住的那台**', async () => {
  // 2026-12-02 实机踩到：回退逻辑只在 AdminApi.startBinding 里，
  // 而面板按钮走的是匿名入口（直接调 bindApi.begin）—— 于是
  // serverUrl 是 undefined，直接落到 SERVER_NOT_ALLOWED。
  //
  // **回退该在两条路的汇合点**（BindApi.begin），不在上游。
  const { api, credentials } = make()
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  const result = await api.bindApi.begin({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
    // **故意不传 serverUrl** —— 那正是面板按钮的形态
  })
  assert.equal(result.ok, true, `失败：${result.code}`)
  assert.match(result.redirectUrl, /^https:\/\/relay\.test\/api\/webauthn\/bind\/page/)
})

test('没设中继又没传 → SERVER_NOT_SET 那类明确失败，不猜', async () => {
  const { api } = make()
  const result = await api.bindApi.begin({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.ok, false)
  // **明确失败**，而不是静默跳到一台写死的机器上。
  assert.equal(result.code, 'SERVER_NOT_ALLOWED')
})

test('**连接中继的 options 由中继出** —— 不是 host 自己造 challenge', async () => {
  // 2026-12-06 修：challenge 必须由**验它的那一方**签发。
  //
  // 原来 host 用自己的 passkey.beginLogin() 造 options，而中继的 finish
  // 去它自己的挑战池里找 —— 找不到。所以改成向中继要。
  //
  // **2026-12-07 补**：现在这条路上还要把钥匙交给中继（它要验登录），
  // 所以判据看的是「它确实向 `/login/begin` 发了请求」，而不是
  // 「没有中继时它失败」（测试里 fetch 被别处替换过，那条不稳）。
  const { api, credentials } = make()
  seedActive(credentials, 'https://dsh.g41.moe')

  const calls = []
  const original = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), body: init?.body })
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ challenge: 'C', allowCredentials: [], rpId: 'dsh.g41.moe' }),
      json: async () => ({ challenge: 'C', allowCredentials: [], rpId: 'dsh.g41.moe' }),
    }
  }
  try {
    await api.beginConnect({
      returnUrl: 'http://harukax.lan:8625/api/webauthn/panel',
      requestOrigin: 'http://harukax.lan:8625',
    })
  } finally {
    globalThis.fetch = original
  }

  const begin = calls.find((c) => c.url.endsWith('/api/webauthn/login/begin'))
  assert.ok(begin !== undefined, '没有向中继要 options')

  // **并且把钥匙交了上去** —— 中继要验登录，就得有那把公钥。
  const sent = JSON.parse(begin.body ?? '{}')
  assert.ok(sent.key !== undefined, 'begin 没有带上钥匙')
  assert.equal(typeof sent.key.publicKey, 'string', '公钥没带上')
  assert.equal(typeof sent.key.credentialId, 'string', 'credentialId 没带上')
})

// ## 「这把钥匙不在了」与「从来没绑过」要分开（2026-12-05）
//
// 它们给人的下一步完全不同：
//
//     CREDENTIAL_REVOKED   被作废了 —— 请重新绑定
//     UNKNOWN_CREDENTIAL   这台机器上没有这把钥匙
//
// 而这一段是 **host 自己就知道** 的那一类：还没开始碰钥匙，
// 所以能立刻、确定地说出来。中继那边的不认（RELAY_LOGIN_REJECTED）
// 含义更模糊，不在那里冒充。
test('已作废的钥匙连不了 —— 明确说失效，不说"未知凭据"', async () => {
  const { api, credentials } = make()
  credentials.put({
    credentialId: 'gone', publicKey: 'pk', hostId: 'h', userName: 'u',
    status: 'active', serverOrigin: 'https://relay.test',
  })
  credentials.revoke('gone')
  const result = await api.beginConnect({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
    credentialId: 'gone',
  })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'CREDENTIAL_REVOKED')
})

test('待激活的钥匙 —— 是"还没启用"，不是失效', async () => {
  const { api, credentials } = make()
  credentials.put({
    credentialId: 'pend', publicKey: 'pk', hostId: 'h', userName: 'u',
    status: 'pending', serverOrigin: 'https://relay.test',
  })
  const result = await api.beginConnect({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
    credentialId: 'pend',
  })
  assert.equal(result.code, 'CREDENTIAL_PENDING')
})

test('一把可用的都没有 —— 说"没有可用的钥匙"', async () => {
  const { api } = make()
  const result = await api.beginConnect({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
  })
  assert.equal(result.code, 'NO_ACTIVE_CREDENTIAL')
})

test('**老凭据没有地址时，退回「上次验证过的」**', () => {
  // 「地址随凭据走」是 2026-12-05 才定的，在那之前绑定的凭据没有 serverOrigin。
  // 而它们本来是有中继的 —— 地址记在那一格里。
  //
  // **这不算把地址变回全局默认值**：新凭据永远走自己的那份，
  // 只有历史凭据才落到这条兜底上。
  const { api, credentials } = make()
  credentials.put({
    credentialId: 'old', publicKey: 'pk', hostId: 'h', userName: 'u',
    status: 'active', // **没有 serverOrigin** —— 就是老凭据的样子
  })
  credentials.setLastVerifiedServer({ origin: 'https://relay.test' })
  return api.beginConnect({
    returnUrl: 'http://localhost:8625/api/webauthn/panel',
    requestOrigin: 'http://localhost:8625',
    credentialId: 'old',
  }).then((result) => {
    // **地址取到了** —— 它没落回 SERVER_NOT_SET。
    // 而 options 现在由中继出，测试里没有中继，所以会停在网络那一步。
    assert.notEqual(result.code, 'SERVER_NOT_SET', '没有退回「上次验证过的」地址')
  })
})

test('**注销登记不动 socket** —— 它清的是本机那份记录', async () => {
  // 2026-12-07 她定的 C：「注销登记」是独立动作，不是「断开」。
  // 断开断的是 socket，而这条路上没有 socket。
  const { api, credentials } = make()
  credentials.setDeviceToken('tok')
  const result = await api.unregister()
  assert.equal(result.ok, true)
  assert.equal(credentials.getDeviceToken(), undefined, '设备 token 没被清掉')
  // 再注销一次：说清状态，不是崩
  assert.equal((await api.unregister()).code, 'NOT_REGISTERED')
})
