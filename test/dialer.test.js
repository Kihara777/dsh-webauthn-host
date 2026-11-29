/**
 * 隧道响应器：**有人要连才建，没人连就不建**。
 *
 * 2026-11-29 她纠正过一次：我原来写的是常驻拨号循环，
 * 那等于「只要登记过就把门一直开着」。**拨号由 client 发起。**
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { HostDialer } from '../src/dialer.js'

function fakeConnectionModule({ failWith } = {}) {
  const state = { opened: 0, closed: 0 }
  return {
    state,
    load: async () => ({
      Connection: {
        async open() {
          if (failWith !== undefined) throw failWith
          state.opened += 1
          let release
          const closedPromise = new Promise((r) => { release = r })
          return {
            closed: closedPromise,
            close() { state.closed += 1; release({ code: 1000, reason: 'test' }) },
          }
        },
      },
    }),
  }
}

const CREDS = { hostId: 'h', serverUrl: 'https://relay.test', deviceToken: 'tok' }

function withFetch(responses, fn) {
  return async () => {
    const original = globalThis.fetch
    globalThis.fetch = async () => {
      const next = responses.shift()
      if (next === undefined) throw new Error('没有更多预设响应')
      return {
        ok: next.ok ?? true,
        status: next.status ?? 200,
        async json() { return next.body ?? { id: 't1', url: 'http://x', connectUrl: 'ws://x', token: 'tok' } },
        async text() { return next.text ?? '' },
      }
    }
    try { await fn() } finally { globalThis.fetch = original }
  }
}

test('**没有人要连时一条隧道都不建**', async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => CREDS,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  // 这一版没有 start() —— 构造之后什么都不发生。
  await new Promise((r) => setTimeout(r, 150))
  assert.equal(mod.state.opened, 0, '没人连却建了隧道')
  assert.equal(dialer.activeCount, 0)
})

test('收到连接请求才建隧道', withFetch([{ ok: true }], async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => CREDS,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  const result = await dialer.openFor('conn-1')
  assert.equal(result.ok, true)
  assert.equal(mod.state.opened, 1)
  assert.equal(dialer.activeCount, 1)
}))

test('同一个连接重复请求 → 只建一条', withFetch([{ ok: true }], async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => CREDS,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  await dialer.openFor('conn-1')
  const again = await dialer.openFor('conn-1')
  assert.equal(again.ok, true)
  // **重复的「有人要连」不该开第二条通道**。
  assert.equal(mod.state.opened, 1)
}))

test('客户端走了就拆 —— 不为一个不在的访客维持通道', withFetch([{ ok: true }], async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => CREDS,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  await dialer.openFor('conn-1')
  dialer.closeFor('conn-1')
  await new Promise((r) => setTimeout(r, 20))
  assert.equal(dialer.activeCount, 0)
}))

test('没有凭据时收到请求 → 拒绝，不炸', async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => undefined,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  const result = await dialer.openFor('conn-1')
  assert.equal(result.ok, false)
  assert.equal(result.code, 'NO_CREDENTIALS')
  assert.equal(mod.state.opened, 0)
})

test('申请隧道失败 → 带上状态码', withFetch([{ ok: false, status: 401 }], async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => CREDS,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  const result = await dialer.openFor('conn-1')
  assert.equal(result.ok, false)
  // **401 是 token 不对，5xx 是中继坏了** —— 两种处置不同。
  assert.equal(result.code, 'APPLY_401')
}))

test('stop 之后不再建', withFetch([{ ok: true }], async () => {
  const mod = fakeConnectionModule()
  const dialer = new HostDialer({
    readCredentials: () => CREDS,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: mod.load,
  })
  await dialer.openFor('conn-1')
  await dialer.stop()
  const after = await dialer.openFor('conn-2')
  assert.equal(after.ok, false)
  assert.equal(after.code, 'STOPPED')
  assert.equal(dialer.activeCount, 0)
}))
