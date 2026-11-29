/**
 * hostId ↔ userHandle 的换算 —— **中继靠它从 assertion 反推要路由到哪台 host**。
 *
 * ## 为什么用哈希而不是编码
 *
 * `userHandle` 只有 16 字节，装不下 26 字符的 ULID。而哈希给的是定长、
 * 无结构、无碰撞（128 位截断）的值 —— 且**不可逆**。
 *
 * 不可逆是好事：中继拿到 userHandle 之后**算不出 hostId**，
 * 只能「对每个在线 host 现算一次比对」。那意味着
 *
 *     **中继必须知道有哪些 host 在线，才能完成这次匹配**
 *         ↓
 *     而在线列表本来就是它内存里的连接表
 *         ↓
 *     **它不因此多存任何东西** —— 比完就丢
 *
 * ## 为什么不直接在 userHandle 里塞 hostId 的前缀
 *
 * 前缀可逆，也就意味着任何拿到 userHandle 的一方（包括中继日志）
 * 都能直接读出 hostId。而哈希不行。
 */

import { createHash } from 'node:crypto'

/** userHandle 的字节数。WebAuthn 规范允许 1..64，我们固定 16。 */
export const USER_HANDLE_BYTES = 16

/**
 * hostId → userHandle（base64url，22 字符）。
 *
 * **同一个 hostId 永远得到同一个值** —— 那是「同一台机器一个账户」的前提。
 */
export function userHandleForHostId(hostId) {
  return createHash('sha256')
    .update(String(hostId), 'utf8')
    .digest()
    .subarray(0, USER_HANDLE_BYTES)
    .toString('base64url')
}

/**
 * 在给定的候选 hostId 里找出 userHandle 对应的那一台。
 *
 * **候选从哪来**：中继的连接表（在线的 host）。所以这个函数
 * 只在「有连接」时才有意义 —— 离线的 host 匹配不出来，
 * 而那也是对的：连不上的机器没有路由的必要。
 *
 * @param {string} userHandle assertion 里回来的那个值
 * @param {Iterable<string>} candidateHostIds
 * @returns {string | undefined}
 */
export function hostIdForUserHandle(userHandle, candidateHostIds) {
  if (typeof userHandle !== 'string' || userHandle === '') return undefined
  for (const hostId of candidateHostIds) {
    // **用相等比较而不是逐个字节拼**：值的来源是两头各自的哈希，
    // 没有时序侧信道可言，但保持写法统一。
    if (userHandleForHostId(hostId) === userHandle) return hostId
  }
  return undefined
}
