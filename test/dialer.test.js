/**
 * 自拨号：什么时候拨、拨失败怎么办、什么时候停。
 *
 * **这一层不测帧协议**（那是 vendor 的 Connection）。它测的是编排：
 * 凭据缺了不该炸、断了要退避重连、stop 之后不许再连。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { HostDialer } from '../src/dialer.js'

/** 假 Connection：closed 是一个可控的 promise。 */
function fakeConnectionModule({ failWith } = {}) {
  const state = { opened: 0, closed: 0 }
  return {
    state,
    async load() {
      return {
        Connection: {
          async open() {
            if (failWith !== undefined) throw failWith
            state.opened += 1
            let release
            const closedPromise = new Promise((r) => { release = r })
            return {
              closed: closedPromise,
              close() { state.closed += 1; release({ code: 1000, reason: 'test' }) },
              // 让测试能主动断开这条连接（模拟中继重启）
              __drop: () => release({ code: 1006, reason: 'dropped' }),
            }
          },
        },
      }
    },
  }
}

function fakeFetch(responses) {
  return async (url) => {
    const next = responses.shift()
    if (next === undefined) throw new Error('没有更多预设响应')
    return {
      ok: next.ok ?? true,
      status: next.status ?? 200,
      async json() { return next.body ?? { id: 't1', url: 'http://x', connectUrl: 'ws://x', token: 'tok' } },
      async text() { return '' },
    }
  }
}

test('没配凭据 → 不拨，也不报错', async () => {
  const mod = fakeConnectionModule()
  let dialed = 0
  const dialer = new HostDialer({
    readCredentials: () => undefined,
    targetUrl: 'http://127.0.0.1:8625',
    log: () => {},
    loadConnection: async () => { dialed += 1; return mod.load() },
  })
  dialer.start()
  await new Promise((r) => setTimeout(r, 100))
  await dialer.stop()
  // **没凭据时不该去申请、也不该拨号** —— 那是「还没绑定」，不是错误。
  assert.equal(dialed, 0)
})

test('有凭据 → 申请 + 拨号', async () => {
  const mod = fakeConnectionModule()
  const originalFetch = globalThis.fetch
  globalThis.fetch = fakeFetch([{ ok: true }])
  try {
    const dialer = new HostDialer({
      readCredentials: () => ({ hostId: 'h', serverUrl: 'https://r', deviceToken: 't' }),
      targetUrl: 'http://127.0.0.1:8625',
      log: () => {},
      loadConnection: mod.load,
    })
    dialer.start()
    await new Promise((r) => setTimeout(r, 150))
    assert.equal(mod.state.opened, 1)
    await dialer.stop()
    assert.equal(mod.state.closed, 1, 'stop 之后当前连接要被关掉')
  } finally { globalThis.fetch = originalFetch }
})

test('申请失败 → 带上状态码，且不拨号', async () => {
  const mod = fakeConnectionModule()
  const originalFetch = globalThis.fetch
  globalThis.fetch = fakeFetch([{ ok: false, status: 401 }])
  const logs = []
  try {
    const dialer = new HostDialer({
      readCredentials: () => ({ hostId: 'h', serverUrl: 'https://r', deviceToken: 'bad' }),
      targetUrl: 'http://127.0.0.1:8625',
      log: (m, d) => logs.push([m, d]),
      loadConnection: mod.load,
    })
    dialer.start()
    await new Promise((r) => setTimeout(r, 200))
    await dialer.stop()
    assert.equal(mod.state.opened, 0, '申请失败却拨号了')
    // **状态码要出现在日志里**：401 是 token 不对，5xx 是中继坏了，处置不同。
    const text = JSON.stringify(logs)
    assert.match(text, /401/)
  } finally { globalThis.fetch = originalFetch }
})

test('连接断开 → 会自动重连', async () => {
  const mod = fakeConnectionModule()
  const originalFetch = globalThis.fetch
  globalThis.fetch = fakeFetch([{ ok: true }, { ok: true }])
  try {
    const dialer = new HostDialer({
      readCredentials: () => ({ hostId: 'h', serverUrl: 'https://r', deviceToken: 't' }),
      targetUrl: 'http://127.0.0.1:8625',
      log: () => {},
      loadConnection: mod.load,
    })
    dialer.start()
    await new Promise((r) => setTimeout(r, 150))
    assert.equal(mod.state.opened, 1)
    // 模拟中继重启把连接断了
    dialer.connection?.__drop()
    // 退避第一档是 1 秒
    await new Promise((r) => setTimeout(r, 1400))
    assert.equal(mod.state.opened, 2, '断开之后没有重连')
    await dialer.stop()
  } finally { globalThis.fetch = originalFetch }
})

test('stop 之后不再重连', async () => {
  const mod = fakeConnectionModule()
  const originalFetch = globalThis.fetch
  globalThis.fetch = fakeFetch([{ ok: true }, { ok: true }, { ok: true }])
  try {
    const dialer = new HostDialer({
      readCredentials: () => ({ hostId: 'h', serverUrl: 'https://r', deviceToken: 't' }),
      targetUrl: 'http://127.0.0.1:8625',
      log: () => {},
      loadConnection: mod.load,
    })
    dialer.start()
    await new Promise((r) => setTimeout(r, 150))
    await dialer.stop()
    const opened = mod.state.opened
    await new Promise((r) => setTimeout(r, 1200))
    assert.equal(mod.state.opened, opened, 'stop 之后还在重连')
  } finally { globalThis.fetch = originalFetch }
})
