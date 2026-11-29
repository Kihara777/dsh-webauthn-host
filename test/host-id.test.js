/**
 * hostId ↔ userHandle 的换算。
 *
 * 它同时承担两件事：**身份**（钥匙里那条记录是谁）与**寻址**（要连哪台 host）。
 * 所以它错了，后果是「连错机器」而不是「连不上」——后者容易发现，前者不容易。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { userHandleForHostId, hostIdForUserHandle, USER_HANDLE_BYTES } from '../src/host-id.js'

const HOST = '01JGXQ000000000000000000AA'

test('userHandle 是 16 字节的 base64url —— WebAuthn 的硬要求', () => {
  const handle = userHandleForHostId(HOST)
  // 16 字节 → 22 字符（无填充）
  assert.equal(handle.length, 22)
  assert.match(handle, /^[A-Za-z0-9_-]{22}$/)
  assert.equal(Buffer.from(handle, 'base64url').byteLength, USER_HANDLE_BYTES)
})

test('同一个 hostId 永远得到同一个 userHandle —— 「一台机器一个账户」的前提', () => {
  assert.equal(userHandleForHostId(HOST), userHandleForHostId(HOST))
})

test('不同 hostId 得到不同 userHandle', () => {
  const a = userHandleForHostId('01JGXQ000000000000000000AA')
  const b = userHandleForHostId('01JGXQ000000000000000000AB')
  // 只差最后一个字符，哈希也应当完全不同 —— 这测的是「真的在做哈希」
  assert.notEqual(a, b)
})

test('反查：在候选里找回原 hostId', () => {
  const handle = userHandleForHostId(HOST)
  assert.equal(hostIdForUserHandle(handle, ['other-1', HOST, 'other-2']), HOST)
})

test('反查：不在候选里就返回 undefined —— 离线的 host 匹配不出来', () => {
  const handle = userHandleForHostId(HOST)
  // **这是对的**：连不上的机器没有路由的必要。
  assert.equal(hostIdForUserHandle(handle, ['other-1', 'other-2']), undefined)
})

test('空或非字符串的 userHandle 不抛错', () => {
  assert.equal(hostIdForUserHandle('', [HOST]), undefined)
  assert.equal(hostIdForUserHandle(undefined, [HOST]), undefined)
  assert.equal(hostIdForUserHandle(null, [HOST]), undefined)
})

test('候选为空时不抛错', () => {
  assert.equal(hostIdForUserHandle(userHandleForHostId(HOST), []), undefined)
})

test('**不可逆**：从 userHandle 拿不到 hostId 的任何前缀', () => {
  const handle = userHandleForHostId(HOST)
  const raw = Buffer.from(handle, 'base64url')
  // hostId 是 ASCII；如果 userHandle 里编了它的前缀，就会在字节里看到。
  const hostBytes = Buffer.from(HOST, 'utf8')
  const overlap = raw.some((_, i) =>
    i + 4 <= raw.length && raw.subarray(i, i + 4).equals(hostBytes.subarray(0, 4)))
  assert.equal(overlap, false, 'userHandle 里出现了 hostId 的字节 —— 那不是哈希')
})
