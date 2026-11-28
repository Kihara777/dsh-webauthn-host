/**
 * 单元测试：管理 API 的五条规则。
 *
 * 它决定界面上哪些按钮能点。**而它错的方向只有一个：让用户点了不该点的东西**
 * —— 那往往是不可逆的。所以每条「本该拒绝」的都要单独测。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AdminApi } from '.././src/admin-api.js'
import { HostCredentialStore } from '.././src/host-credentials.js'
import { ActiveCredentials } from '.././src/account-tokens.js'

const HOST_ID = '01JGXQ000000000000000000AA'

function make() {
  const dir = mkdtempSync(join(tmpdir(), 'admin-'))
  const credentials = new HostCredentialStore(join(dir, 'creds.json'))
  const activeCredentials = new ActiveCredentials()
  const api = new AdminApi({ credentials, activeCredentials, hostId: HOST_ID })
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
  const { api } = make()
  const result = await api.startBinding({ returnUrl: 'http://localhost:8625/admin' })
  assert.equal(result.ok, false)
  assert.equal(result.code, 'BINDING_DISABLED')
})

test('空库的列表是空数组，不是 undefined', () => {
  const { api } = make()
  assert.deepEqual(api.list(), [])
})
