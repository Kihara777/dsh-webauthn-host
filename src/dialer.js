/**
 * host 侧的隧道响应器 —— **有人要连时才建，没人连就不建**。
 *
 * ## 改正记录（2026-11-29）
 *
 * 这一版之前写成了「常驻拨号循环」：凭据库里有设备 token 就一直拨、
 * 断了就重连。**那是错的模型。**
 *
 * 她指出：**拨号由 client 发起** —— client 用自己的钥匙登录中继，
 * 说「我要连 host X」，中继把这件事转给 host，host 才建隧道。
 *
 * 而我那一版等于「只要登记过，就把你家的门一直开着」：
 *
 *     · 没人访问时也维持一条通往公网的通道
 *     · 而「登记」与「对外服务」被搅成一件事
 *
 * 现在：**没有请求就没有隧道。**
 *
 * ## 与 19 帧那条连接的关系
 *
 * host 本来就有一条到中继的长连接（`connector.js`，走 19 帧控制协议），
 * 用来收 `connect.incoming`。隧道是**那条连接之上的按需附加物**。
 */

import { setTimeout as sleep } from 'node:timers/promises'

/** 退避序列（毫秒）。**只在「建立失败」时用**，不是重连循环。 */
const BACKOFF_MS = [1_000, 2_000, 5_000, 15_000, 30_000]

export class HostDialer {
  /**
   * @param {object} options
   * @param {() => ({ hostId: string, serverUrl: string, deviceToken: string } | undefined)} options.readCredentials
   * @param {string} options.targetUrl  本地 dsh（隧道建好后请求转到这里）
   * @param {(message: string, detail?: unknown) => void} [options.log]
   * @param {() => Promise<typeof import('../vendor/hostc/dist/index.js')>} options.loadConnection
   */
  constructor({ readCredentials, targetUrl, log = () => {}, loadConnection }) {
    this.readCredentials = readCredentials
    this.targetUrl = targetUrl
    this.log = log
    this.loadConnection = loadConnection
    /** connectionId → { connection, close }  **按需**建立的那些 */
    this.tunnels = new Map()
    this.stopped = false
  }

  /**
   * 中继说「有人要连」。**这时才建隧道。**
   *
   * @param {string} connectionId
   * @returns {Promise<{ ok: boolean, code?: string }>}
   */
  async openFor(connectionId) {
    if (this.stopped) return { ok: false, code: 'STOPPED' }
    if (this.tunnels.has(connectionId)) {
      // **已经有一条了** —— 重复的「有人要连」不该开第二条。
      return { ok: true }
    }
    const credentials = this.readCredentials()
    if (credentials === undefined) {
      // 没登记过就没人能连你 —— 而「有人要连」这件事本身就说明登记过。
      this.log('收到连接请求，但本机没有登记凭据')
      return { ok: false, code: 'NO_CREDENTIALS' }
    }

    const { serverUrl, deviceToken } = credentials
    const base = serverUrl.replace(/\/$/, '')
    const res = await fetch(`${base}/api/v1/tunnels`, {
      method: 'POST',
      headers: { authorization: `Bearer ${deviceToken}` },
    })
    if (!res.ok) {
      const body = await res.text().catch(() => '')
      this.log('申请隧道失败', { status: res.status, body: body.slice(0, 120) })
      return { ok: false, code: `APPLY_${res.status}` }
    }
    const tunnel = await res.json()

    const { Connection } = await this.loadConnection()
    const connection = await Connection.open({
      tunnel: { id: tunnel.id, url: tunnel.url, connectUrl: tunnel.connectUrl, token: tunnel.token },
      target: new URL(this.targetUrl),
      // **最小版本放行一切**：真实授权（哪些路径可达、注入什么 cookie）
      // 属于「对外暴露 webui」那件更重的事，还没做。
      authorize: (request) => request,
      stripResponseHeaders: (headers) => headers,
      onRequest: () => {},
    })
    this.tunnels.set(connectionId, connection)
    this.log('隧道已建立（应 client 请求）', { connectionId: connectionId.slice(0, 8) })

    // **客户端走了就拆** —— 不为一个已经不在的访客维持一条通道。
    connection.closed.then(() => {
      this.tunnels.delete(connectionId)
      this.log('隧道已拆', { connectionId: connectionId.slice(0, 8) })
    }).catch(() => undefined)

    return { ok: true }
  }

  /** 那条连接对应的访问结束了。 */
  closeFor(connectionId) {
    const connection = this.tunnels.get(connectionId)
    if (connection === undefined) return false
    try { connection.close(1000, 'CLIENT_DONE') } catch { /* 已经死了 */ }
    this.tunnels.delete(connectionId)
    return true
  }

  /** 停：拆掉所有按需建立的隧道。 */
  async stop() {
    this.stopped = true
    for (const [id] of [...this.tunnels]) this.closeFor(id)
    await sleep(0)
  }

  get activeCount() {
    return this.tunnels.size
  }
}
