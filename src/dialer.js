/**
 * host 自拨号：让 dsh 自己去中继开一条隧道，把 Web UI 露出去。
 *
 * ## 它做四件事
 *
 *     ① 读凭据库：拿到 hostId、中继地址、设备 token
 *     ② POST /api/v1/tunnels          申请一条隧道（一次性凭证）
 *     ③ Connection.open(...)          拨号，之后浏览器请求就落到本地 dsh
 *     ④ **断了就退避重连** —— 网络抖动是常态，不是异常
 *
 * ## 为什么凭据不够就「安静地不拨」
 *
 * 一台还没绑钥匙的 dsh 不该在启动时报错 —— 那会让日志里每天几百条
 * 「没绑定」。**不拨号是合法状态**，不是错误。
 *
 * 所以这里只在自己真的该拨、却拨不成的时候说一句；其余时候安静。
 *
 * ## 为什么用 vendor 的 Connection
 *
 * 帧协议、流量控制、WebSocket 升级都在那份代码里（上游 Apache-2.0）。
 * **我们只负责编排**：什么时候拨、拨失败怎么办、什么时候停。
 */

import { setTimeout as sleep } from 'node:timers/promises'

/** 退避序列（毫秒）。到顶之后一直用最后一个 —— 永不放弃。 */
const BACKOFF_MS = [1_000, 2_000, 5_000, 15_000, 30_000, 60_000]

export class HostDialer {
  /**
   * @param {object} options
   * @param {() => ({ hostId: string, serverUrl: string, deviceToken: string } | undefined)} options.readCredentials
   *   每次重连都重新读 —— 用户可能在这期间改了中继地址或重新绑定。
   * @param {string} options.targetUrl  本地 dsh 的地址（拨号之后请求转到这里）
   * @param {(message: string, detail?: unknown) => void} [options.log]
   * @param {() => Promise<typeof import('../vendor/hostc/dist/index.js')>} options.loadConnection
   *   注入 vendor 的模块 —— 让这一层可以在测试里被替换。
   */
  constructor({ readCredentials, targetUrl, log = () => {}, loadConnection }) {
    this.readCredentials = readCredentials
    this.targetUrl = targetUrl
    this.log = log
    this.loadConnection = loadConnection
    this.stopped = false
    /** 当前那条连接（断开时用它来 close）。 */
    this.connection = undefined
    /** 重连循环的 promise —— 测试要等它。 */
    this.running = undefined
  }

  /** 开始拨号循环。**幂等**：已经在跑就不重复起。 */
  start() {
    if (this.running !== undefined) return this.running
    this.stopped = false
    this.running = this.#loop()
    return this.running
  }

  /** 停：不再重连，并关掉当前连接。 */
  async stop() {
    this.stopped = true
    try {
      this.connection?.close(1000, 'SHUTDOWN')
    } catch {
      // 已经死了的连接不该让关闭流程失败。
    }
    this.connection = undefined
    await this.running?.catch(() => undefined)
    this.running = undefined
  }

  async #loop() {
    let attempt = 0
    while (!this.stopped) {
      const credentials = this.readCredentials()
      if (credentials === undefined) {
        // **没配好不是错误** —— 只是还不该拨。等一会儿再看
        // （用户可能正在面板里填中继地址）。
        await this.#sleepOrStop(10_000)
        continue
      }

      try {
        await this.#dialOnce(credentials)
        // 正常断开（比如中继重启）：**重置退避**，立刻重试。
        attempt = 0
      } catch (error) {
        const wait = BACKOFF_MS[Math.min(attempt, BACKOFF_MS.length - 1)]
        this.log('隧道断开，稍后重连', {
          reason: String(error?.message ?? error).slice(0, 120),
          retryInMs: wait,
          attempt: attempt + 1,
        })
        attempt += 1
        await this.#sleepOrStop(wait)
      }
    }
  }

  /** 拨一次，**一直等到它断开**才返回。 */
  async #dialOnce(credentials) {
    const { hostId, serverUrl, deviceToken } = credentials
    const base = serverUrl.replace(/\/$/, '')

    // ① 申请
    const res = await fetch(`${base}/api/v1/tunnels`, {
      method: 'POST',
      headers: { authorization: `Bearer ${deviceToken}` },
    })
    if (!res.ok) {
      // **把状态码带上**：401 是 token 不对（该重新登录），
      // 403 是角色不对，5xx 是中继自己坏了 —— 三种处置完全不同。
      const body = await res.text().catch(() => '')
      throw new Error(`申请隧道失败 ${res.status} ${body.slice(0, 120)}`)
    }
    const tunnel = await res.json()

    // ② 拨号
    const { Connection } = await this.loadConnection()
    const connection = await Connection.open({
      tunnel: {
        id: tunnel.id,
        url: tunnel.url,
        connectUrl: tunnel.connectUrl,
        token: tunnel.token,
      },
      target: new URL(this.targetUrl),
      // **最小版本放行一切**：真实授权（哪些路径可达、注入什么 cookie）
      // 属于「对外暴露 webui」这件更重的事，还没做。
      authorize: (request) => request,
      stripResponseHeaders: (headers) => headers,
      onRequest: () => {},
    })
    this.connection = connection
    this.log('隧道已建立', { hostId })

    // ③ 等它断开 —— **这是这个循环的节拍**
    const closed = await connection.closed
    this.connection = undefined
    if (this.stopped) return
    throw new Error(`隧道关闭 ${closed?.code ?? '?'} ${closed?.reason ?? ''}`.trim())
  }

  async #sleepOrStop(ms) {
    const until = Date.now() + ms
    while (!this.stopped && Date.now() < until) {
      await sleep(Math.min(500, until - Date.now()))
    }
  }
}
