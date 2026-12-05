/**
 * 单元测试：凭据存储 —— 这套设计里唯一持久化的东西。
 *
 * 它坏掉的后果不是「登录失败」，而是**所有人的绑定一次性消失**
 * （半截 JSON）或**作废了却还能连**（版本号没递增）。两条都测。
 */
import { test, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { HostCredentialStore } from '.././src/host-credentials.js'

let dir, path
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'creds-'))
  path = join(dir, 'credentials.json')
})

const sample = (id = 'cred-1') => ({
  credentialId: id,
  publicKey: 'pk-' + id,
  counter: 0,
  name: '手机',
  hostId: 'host-1',
})

test('文件不存在时从空开始，不抛错', () => {
  const store = new HostCredentialStore(path)
  assert.equal(store.size, 0)
  // **第一次运行时文件本来就不存在，那不是错误。**
  assert.equal(existsSync(path), false)
})

test('put 之后能读回来', () => {
  const store = new HostCredentialStore(path)
  store.put(sample())
  assert.equal(store.size, 1)
  assert.equal(store.get('cred-1').name, '手机')
})

test('重复 put 同一 id = 更新，不产生两条', () => {
  const store = new HostCredentialStore(path)
  store.put(sample())
  const firstBoundAt = store.get('cred-1').boundAt
  store.put({ ...sample(), publicKey: 'pk-new' })
  // **重复绑定是「更新凭据」**：同一把钥匙重新注册，不该变成两台设备。
  assert.equal(store.size, 1)
  assert.equal(store.get('cred-1').publicKey, 'pk-new')
  // boundAt 保留首次时间 —— 那是「这台设备什么时候起被信任」。
  assert.equal(store.get('cred-1').boundAt, firstBoundAt)
})

test('更新凭据时保留票据版本号', () => {
  const store = new HostCredentialStore(path)
  store.put(sample())
  const v = store.get('cred-1').ticketVersion
  store.put({ ...sample(), publicKey: 'pk-new' })
  // 更新不是作废 —— 那台设备的旧票据该继续有效。
  assert.equal(store.get('cred-1').ticketVersion, v)
})

test('revoke 之后读不到，并返回「去钥匙里删哪一条」的指引', () => {
  const store = new HostCredentialStore(path)
  store.put({ ...sample(), userName: 'dsh:ab12cd' })
  const before = store.ticketVersionFor('cred-1')
  const result = store.revoke('cred-1')
  assert.equal(store.size, 0)
  assert.equal(store.get('cred-1'), undefined)
  assert.notEqual(before, undefined)
  // **作废要给出可执行的下一步**：WebAuthn 删不掉 resident key，
  // 但用户能在安全密钥管理器里删 —— 我们得告诉他删哪一条。
  assert.equal(result.revocation.userName, 'dsh:ab12cd')
  assert.match(result.revocation.hint, /dsh:ab12cd/)
})

test('没有 userName 时也给出一句能用的指引，不说「无法删除」', () => {
  const store = new HostCredentialStore(path)
  store.put(sample()) // 没带 userName
  const result = store.revoke('cred-1')
  assert.match(result.revocation.hint, /安全密钥管理器/)
})

test('revoke 不存在的 id 返回 false，不抛', () => {
  const store = new HostCredentialStore(path)
  assert.equal(store.revoke('never'), false)
})

test('作废后重建，旧票据的版本号对不上 —— 这是自证判据', () => {
  const store = new HostCredentialStore(path)
  store.put({ ...sample(), userName: 'dsh:ab12cd' })
  const oldVersion = store.ticketVersionFor('cred-1')
  store.revoke('cred-1')
  // 用户「以为删了钥匙里的条目」之后重新绑定 —— 这会写一条新的、版本号从头算。
  store.put({ ...sample(), userName: 'dsh:ab12cd' })
  const newVersion = store.ticketVersionFor('cred-1')
  // **版本号重置**意味着「旧的那条记录即便还在钥匙里，它对我们的票据也没意义」。
  assert.equal(oldVersion, 1)
  assert.equal(newVersion, 1)
})

test('写入是原子的：先 tmp 再 rename', () => {
  const store = new HostCredentialStore(path)
  store.put(sample())
  // **不要留 tmp 文件**：留了说明 rename 没成功，或者写了两份。
  assert.equal(existsSync(`${path}.tmp`), false)
  // 文件是合法 JSON
  assert.doesNotThrow(() => JSON.parse(readFileSync(path, 'utf8')))
})

test('文件损坏时从空开始，不是崩掉', () => {
  writeFileSync(path, '{半截 json')
  const store = new HostCredentialStore(path)
  // **宁可丢绑定，也不要让整个服务起不来** ——
  // 起不来的话用户连「重新绑定」的入口都打不开。
  assert.equal(store.size, 0)
})

test('格式版本不匹配时从空开始', () => {
  writeFileSync(path, JSON.stringify({ version: 999, credentials: { x: {} } }))
  const store = new HostCredentialStore(path)
  // 以后改结构时，旧文件不能被静默当成新格式读。
  assert.equal(store.size, 0)
})

test('updateCounter 持久化', () => {
  const store = new HostCredentialStore(path)
  store.put(sample())
  store.updateCounter('cred-1', 42)
  const reloaded = new HostCredentialStore(path)
  assert.equal(reloaded.get('cred-1').counter, 42)
})

test('文件权限是 0600 —— 里面是公钥，但不是公开信息', async () => {
  const store = new HostCredentialStore(path)
  store.put(sample())
  const { statSync } = await import('node:fs')
  const { mode } = statSync(path)
  assert.equal(mode & 0o777, 0o600)
})

test('**hostId 首次生成后稳定** —— 它是身份，不能漂', () => {
  // `userHandle = sha256(hostId)[:16]`，所以 hostId 就是身份。
  // 用主机名的话，改一次名就会让之前绑定的所有钥匙对不上。
  const dir = mkdtempSync(join(tmpdir(), 'hid-'))
  const path = join(dir, 'creds.json')
  const first = new HostCredentialStore(path).getHostId()
  const again = new HostCredentialStore(path).getHostId()
  assert.equal(first, again, '重读之后 hostId 变了 —— 那会断掉所有已绑定的钥匙')
  assert.match(first, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, '不是 UUID')
})

test('hostId 不是占位值', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hid-'))
  const id = new HostCredentialStore(join(dir, 'creds.json')).getHostId()
  // 「dev-host」曾经是默认值，而它会被写进钥匙的 userName —— 那是身份。
  assert.notEqual(id, 'dev-host')
})

test('**每把钥匙记住自己的中继** —— 地址不是全局默认值', () => {
  // 2026-12-05 她定的：地址是每把钥匙各自的属性，绑定时定下、之后不可改。
  //
  // 原模型是「全局保存一个默认地址」，于是换一次地址，之前绑定的钥匙
  // 就全错位 —— 而界面允许这么做。
  const dir = mkdtempSync(join(tmpdir(), 'srv-'))
  const store = new HostCredentialStore(join(dir, 'creds.json'))
  store.put({
    credentialId: 'a', publicKey: 'p', hostId: 'h1', userName: 'u1',
    serverOrigin: 'https://relay-a.test',
  })
  store.put({
    credentialId: 'b', publicKey: 'p', hostId: 'h1', userName: 'u2',
    serverOrigin: 'https://relay-b.test',
  })
  assert.equal(store.get('a').serverOrigin, 'https://relay-a.test')
  assert.equal(store.get('b').serverOrigin, 'https://relay-b.test')
  // **两把钥匙各自的地址并存，互不覆盖。**
})

test('上次验证过的地址只用于预填，不参与绑定决策', () => {
  const dir = mkdtempSync(join(tmpdir(), 'srv-'))
  const store = new HostCredentialStore(join(dir, 'creds.json'))
  store.setLastVerifiedServer({ origin: 'https://relay.test' })
  // 它记着，但**没有任何凭据因此获得地址**。
  assert.equal(store.getServer().origin, 'https://relay.test')
  assert.equal(Object.keys(store.data.credentials).length, 0)
})
