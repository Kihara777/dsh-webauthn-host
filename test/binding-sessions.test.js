/**
 * 单元测试：绑定会话的一次性、TTL、与「授权才可完成」。
 *
 * 这一层是整条绑定链的**唯一可信锚**：它错了，别人就能用一张猜到的
 * pendingId 完成一次绑定，而 host 事后看不出来。
 */
import { test } from 'node:test'
import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'
import { BindingSessions, BINDING_TTL_MS } from '.././src/binding-sessions.js'

/** 可控时钟 —— 测 TTL 不能靠 sleep 5 分钟。 */
function makeClock(start = 1_000_000) {
  let t = start
  return { now: () => t, advance: (ms) => { t += ms } }
}

const sample = { hostId: 'host-1', returnUrl: 'http://localhost:8625/admin' }

test('默认状态下是 frozen，不能直接完成', () => {
  const s = new BindingSessions()
  const session = s.create(sample)
  assert.equal(session.state, 'frozen')
  // **这一条是「发起者 = 执行者」的底线**：光有 id 不代表能做这件事。
  const result = s.consume(session.id)
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'not_authorized')
})

test('授权之后才能完成，且只能完成一次', () => {
  const s = new BindingSessions()
  const { id } = s.create(sample)
  assert.equal(s.authorize(id).ok, true)
  assert.equal(s.consume(id).ok, true)
  // **用完即删**：再完成一次必须是「查不到」，不是「已经做过」。
  const again = s.consume(id)
  assert.equal(again.ok, false)
  assert.equal(again.reason, 'unknown_or_expired')
})

test('首次绑定可以一开始就 ready（没有旧凭据可授权）', () => {
  const s = new BindingSessions()
  const { id, state } = s.create({ ...sample, requiresAuthorization: false })
  assert.equal(state, 'ready')
  assert.equal(s.consume(id).ok, true)
})

test('授权是幂等的 —— 重复授权不报错也不改状态', () => {
  const s = new BindingSessions()
  const { id } = s.create(sample)
  s.authorize(id)
  const second = s.authorize(id)
  assert.equal(second.ok, true)
  assert.equal(second.session.state, 'ready')
})

test('过期后拿到 undefined，且不再占内存', () => {
  const clock = makeClock()
  const s = new BindingSessions({ now: clock.now })
  const { id } = s.create(sample)
  clock.advance(BINDING_TTL_MS + 1)
  assert.equal(s.get(id), undefined)
  // 取过一次之后就该被清掉，不留尸体。
  assert.equal(s.size, 0)
})

test('过期之后授权与完成都失败', () => {
  const clock = makeClock()
  const s = new BindingSessions({ now: clock.now })
  const { id } = s.create(sample)
  s.authorize(id)
  clock.advance(BINDING_TTL_MS + 1)
  assert.equal(s.authorize(id).ok, false)
  assert.equal(s.consume(id).ok, false)
})

test('新会话会顺手清掉过期的 —— 不靠定时器', () => {
  const clock = makeClock()
  const s = new BindingSessions({ now: clock.now })
  const a = s.create(sample)
  clock.advance(BINDING_TTL_MS + 1)
  s.create(sample) // 新的一次
  // 旧的那条不该还在
  assert.equal(s.get(a.id), undefined)
})

test('id 不可预测 —— 是 UUID 而不是自增', () => {
  const s = new BindingSessions()
  const ids = new Set()
  for (let i = 0; i < 50; i++) ids.add(s.create(sample).id)
  assert.equal(ids.size, 50)
  for (const id of ids) {
    assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
  }
})

test('两条会话互不影响 —— 各自的授权状态独立', () => {
  const s = new BindingSessions()
  const a = s.create(sample)
  const b = s.create(sample)
  s.authorize(a.id)
  // b 没授权，仍然不能完成 —— 别把「有一条 ready」当成「都 ready」。
  assert.equal(s.consume(b.id).ok, false)
  assert.equal(s.consume(a.id).ok, true)
})

test('会话记住 hostId 与 returnUrl，回调时要用', () => {
  const s = new BindingSessions()
  const { id } = s.create({ hostId: 'host-7', returnUrl: 'http://localhost:9999/x', label: '手机' })
  const session = s.get(id)
  assert.equal(session.hostId, 'host-7')
  assert.equal(session.returnUrl, 'http://localhost:9999/x')
  assert.equal(session.label, '手机')
})

test('**create 要保留 server** —— 解构时不在参数里的字段会被丢掉', () => {
  // 2026-12-06 实机：绑定时传了 `server: base`，而 `create()` 的
  // 参数列表里没有 `server` —— 传进去直接被丢掉。
  //
  // **调用方传了也等于没传，而两边代码看起来都对。**
  const sessions = new BindingSessions()
  const session = sessions.create({
    hostId: 'h', returnUrl: 'http://x/y', label: 'l', challenge: 'c', server: 'https://relay.test',
  })
  assert.equal(session.server, 'https://relay.test', 'server 被丢掉了')
})

test('**凭据里只记中继的 origin** —— 不带路径', () => {
  // 2026-12-06 实机：记录成了
  //     https://dsh.g41.moe/api/webauthn/bind/page
  // 而 beginConnect 在后面再接登录路径 →
  //     …/bind/page/api/webauthn/login/page → NOT_IMPLEMENTED
  //
  // 凭据记的是「这台中继是谁」，不是「跳转地址」。
  const src = readFileSync(new URL('../src/bind-api.js', import.meta.url), 'utf8')
  const at = src.indexOf('server: new URL(base).origin')
  assert.ok(at > 0, '没有存 origin')
})
