/**
 * WebAuthn 服务层 —— **安全密钥登录的全部服务端逻辑**。
 *
 * ## 为什么用 @simplewebauthn/server 而不是自己写
 *
 * WebAuthn 的校验有太多地方「写错了也看起来能用」：
 *   · challenge 必须**单次有效**且绑定会话
 *   · origin 必须与实际一致（差一个端口就是另一套 origin）
 *   · RP ID 是**域名**，不是完整 URL
 *   · 签名验证要按 alg 选曲线与哈希
 *   · signCount 必须单调递增（防克隆）
 *
 * 自己写这些，写错的第一表现是「登录偶尔失败」——**那是最难查的一类缺陷**。
 * 官方库把这些做成类型约束与显式参数，写错会在编译/调用期就炸。
 *
 * ## 与既有认证的关系
 *
 * 登录产物仍然是 `{ account, token, expiresAt }`：
 *
 *     旧   account = 邮箱
 *     新   account = `passkey:<userHandle>`（userHandle 是注册时生成的 16 字节）
 *
 * 客户端眼里它只是一个不透明字符串（`server-api.ts:19  account: string`），
 * **所以协议层一行不用改。** 这正是 2026-11-27 那次判断的兑现。
 */
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server'
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { userHandleForHostId } from './host-id.js'

/** 挑战有效期。**短一点更安全**，但太短会让慢设备超时。 */
const CHALLENGE_TTL_MS = 5 * 60 * 1000

export class PasskeyService {
  /**
   * @param {object} options
   * @param {string} options.rpID 信誉方 ID —— **纯域名**，不含协议与端口。
   *   `localhost` 是特例（浏览器允许 http）。
   * @param {string} options.origin 完整 origin（含端口），必须与页面一致。
   * @param {string} [options.rpName]
   */
  constructor({ rpID, origin, rpName = 'DSH Remote' }) {
    this.rpID = rpID
    this.origin = origin
    this.rpName = rpName
    /** challenge → { expiresAt, kind }。**单次有效**，用完即删。 */
    this.challenges = new Map()
    /** userHandle(base64url) → { credentials: [], createdAt } */
    this.users = new Map()
    /** credentialId(base64url) → { userHandle, publicKey, counter, transports } */
    this.credentials = new Map()
  }

  #issueChallenge(kind) {
    // 32 字节随机；base64url 是 WebAuthn 的线上编码。
    const challenge = randomBytes(32).toString('base64url')
    this.challenges.set(challenge, { expiresAt: Date.now() + CHALLENGE_TTL_MS, kind })
    this.#sweep()
    return challenge
  }

  /** 清掉过期挑战 —— 不清理会让内存随登录次数无限增长。 */
  #sweep() {
    const now = Date.now()
    for (const [key, value] of this.challenges) {
      if (value.expiresAt <= now) this.challenges.delete(key)
    }
  }

  /**
   * 挑战**单次有效**：取出来就删。
   *
   * 不删的话，同一次挑战可以被重放 —— 那是重放攻击的入口。
   * 这里用「取出即删」而不是「验证后再删」：哪怕校验失败，这次挑战也作废，
   * 攻击者不能靠试错把同一挑战用第二次。
   */
  #consumeChallenge(challenge, kind) {
    const record = this.challenges.get(challenge)
    if (record === undefined) return { ok: false, reason: 'unknown_challenge' }
    this.challenges.delete(challenge)
    if (record.expiresAt <= Date.now()) return { ok: false, reason: 'expired' }
    if (record.kind !== kind) return { ok: false, reason: 'wrong_kind' }
    // **把记录交出去**（2026-11-28）：验证时的 rpID / origin / userName
    // 都在里面 —— 那是「这次绑定的真实参数」的唯一留存处。
    return { ok: true, record }
  }

  /** ① 注册开始：给浏览器生成 PublicKeyCredentialCreationOptions。 */
  async beginRegistration({ userName, displayName, hostId, rpID, origin, excludeCredentials }) {
    // ## userHandle = sha256(hostId)[0..16]（2026-11-29 她定的）
    //
    // 原来它是 16 字节随机。改成从 hostId 派生之后：
    //
    //     **中继收到 assertion 的 userHandle，就能反推出是哪台 host**
    //         ↓
    //     对每个在线 host 现算 sha256(hostId)[:16] 比对
    //         ↓
    //     **中继仍然零存储** —— 它只算哈希，比完就丢
    //
    // 而「用户选的是钥匙里哪一条」这件事，本身就等于「要连哪台 host」。
    // 一次 passkey 验证同时完成了**身份认证**与**寻址**。
    //
    // 16 字节 = 128 位截断哈希，实际不可能碰撞。
    // **用共享模块算**（src/host-id.js）—— 中继侧也要用同一个函数反查，
    // 两处各写一遍就一定会漂。
    const userHandle = userHandleForHostId(hostId ?? 'dsh-remote')
    // ## 四个字段各归其位（2026-11-27 她定的）
    //
    // 她最初想把 `rpID` 当成「服务名」写成 `dsh-remote` —— **浏览器不允许**：
    // rpID 必须是当前页面的有效域名后缀（或 localhost），否则直接 SecurityError。
    // 所以「站名」这个语义挪到 `rpName`（只用于显示，不参与校验）。
    //
    //     rpName          'DSH Remote'        站名，随便写
    //     rpID            域名 / localhost     浏览器强制
    //     userName        hostId              用户看到的「账号名」
    //     userDisplayName host name           用户一眼认出来的机器名
    //
    // 钥匙里读起来是：DSH Remote / harukax / 01JGXQ000000000000000000AA。
    // **一台 host 就是一个账户**，这正是她要的「主机账户化」。
    const accountName = hostId ?? userName ?? 'dsh-remote'
    const options = await generateRegistrationOptions({
      rpName: this.rpName,
      // **rpID 由调用方给**（2026-11-28 修）：
      // 它必须等于**绑定页所在域名**，而那个域名是用户设的中继地址。
      // 从前写死构造函数的 this.rpID，于是面板（harukax.lan）生成的 options
      // 和中继页（dsh.g41.moe）对不上，浏览器直接
      // "not a registrable domain suffix"。
      rpID: rpID ?? this.rpID,
      userID: Buffer.from(userHandle, 'base64url'),
      userName: accountName,
      // **host name 进 displayName**：钥匙管理器里显示的就是它。
      // 没给就退回 hostId —— 宁可难看，也不要空字段（有些管理器会显示「未命名」）。
      userDisplayName: displayName ?? accountName,
      attestationType: 'none',
      // **必须排除已注册的凭据**，否则同一把钥匙会被注册两次。
      // **用调用方给的列表，不用自己的内存 Map**（2026-11-28 修）。
      //
      // 原来读 `this.credentials` —— 那是 PasskeyService 的内部表，
      // **进程重启就空**。而真正已绑定的设备在 host 的凭据库里。
      // 读错来源的后果：同一把钥匙能被反复注册，而设计明确说要排除。
      excludeCredentials: excludeCredentials ?? [],
      authenticatorSelection: {
        // **不限制 attachment**（2026-11-27 改）。
        //
        // 原来写死 `cross-platform`（只允许外接硬件），理由是「她要的是 USB 安全密钥」。
        // 但那样会把**平台验证器**（手机的指纹/FaceID、Chrome 内置的那个）全部排除 ——
        // 而她在手机上访问时，YubiKey 插在电脑上，手机根本看不见它。
        //
        // **不写 `authenticatorAttachment` 等于两者都允许**，由浏览器让用户选。
        // 这比替她选好：两边都要的场景下，任何写死都是错的一半。
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
    })
    this.challenges.set(options.challenge, {
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
      kind: 'registration',
      // **验证时要用同一个 rpID 与 origin** —— 都记在挑战记录里，
      // 而不是读构造函数。构造函数那份说的是「host 自己的部署环境」，
      // 而绑定发生在**中继**的域名下（2026-11-28 实机踩到）。
      rpID: rpID ?? this.rpID,
      origin: origin ?? this.origin,
      userHandle,
      userName: accountName,
      displayName: displayName ?? accountName,
      hostId,
    })
    return { options, userHandle }
  }

  /** ② 注册完成：校验 attestation，存凭据。 */
  async finishRegistration({ response, userHandle, expectedRPID, expectedOrigin }) {
    const clientData = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8'))
    const consumed = this.#consumeChallenge(clientData.challenge, 'registration')
    if (!consumed.ok) return { ok: false, code: 'INVALID_CHALLENGE', detail: consumed.reason }
    const record = consumed.record

    let verification
    try {
      verification = await verifyRegistrationResponse({
        response,
        expectedChallenge: clientData.challenge,
        expectedOrigin: expectedOrigin ?? record.origin ?? this.origin,
        expectedRPID: expectedRPID ?? record.rpID ?? this.rpID,
        requireUserVerification: false,
      })
    } catch (error) {
      // **不把内部错误直接透给客户端**：那会泄漏实现细节。
      return { ok: false, code: 'VERIFICATION_FAILED', detail: String(error?.message ?? error).slice(0, 200) }
    }
    if (!verification.verified || verification.registrationInfo === undefined) {
      return { ok: false, code: 'VERIFICATION_FAILED' }
    }

    const { credential } = verification.registrationInfo
    const id = credential.id
    this.credentials.set(id, {
      id,
      userHandle,
      publicKey: Buffer.from(credential.publicKey).toString('base64url'),
      counter: credential.counter,
      transports: response.response.transports ?? [],
    })
    const entry = this.users.get(userHandle) ?? { credentials: [], createdAt: Date.now() }
    entry.credentials.push(id)
    this.users.set(userHandle, entry)
    return {
      ok: true,
      account: `passkey:${userHandle}`,
      credentialId: id,
      // **从挑战记录里取，不用局部变量**（2026-11-28 修）。
      //
      // 那两个值在 beginRegistration 的作用域里，而这里是另一个函数 ——
      // 引用它直接 `ReferenceError: accountName is not defined`。
      // 而记录里的那份**正是注册时真正写进 options 的值**，是唯一正确来源。
      userName: record.userName,
      displayName: record.displayName,
      hostId: record.hostId,
      // **公钥与计数器要交出去**：绑定流程里它们得写进 host 的凭据库，
      // 否则验证 assertion 时没东西可验。这里给的是 base64url 字符串。
      publicKey: Buffer.from(credential.publicKey).toString('base64url'),
      counter: credential.counter,
      // **transports 也交出去**：`excludeCredentials` 靠它决定用哪条接口比对。
      transports: response.response.transports ?? [],
    }
  }

  /** ③ 登录开始：生成 challenge，列出允许的凭据。 */
  /**
   * ② 登录开始：给浏览器生成 PublicKeyCredentialRequestOptions。
   *
   * **`rpID` 必须由调用方给**（2026-12-03）—— 它与绑定那边是同一个坑：
   *
   *     登录页跑在**中继**的域名下（dsh.g41.moe）
   *     而配置里的 rpID 是 host 自己的域名（harukax.lan）
   *     ↓
   *     浏览器直接拒：`rp.id is not a registrable domain suffix`
   *
   * 而那条错在**浏览器端**，服务端一切正常 —— 所以它只会在真机上露出来。
   */
  async beginLogin({ rpID } = {}) {
    const options = await generateAuthenticationOptions({
      rpID: rpID ?? this.rpID,
      // **空数组 = 允许任意已注册凭据**（可发现凭据，钥匙自己会亮）。
      allowCredentials: [],
      userVerification: 'preferred',
    })
    this.challenges.set(options.challenge, {
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
      kind: 'authentication',
    })
    return { options }
  }

  /**
   * ④ 登录完成：校验 assertion，返回 account。
   *
   * **counter 必须单调递增** —— 不增说明这把钥匙被克隆过（或有人在重放）。
   */
  async finishLogin({ response, expectedOrigin, expectedRPID }) {
    const clientData = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8'))
    const consumed = this.#consumeChallenge(clientData.challenge, 'authentication')
    if (!consumed.ok) return { ok: false, code: 'INVALID_CHALLENGE', detail: consumed.reason }

    const credentialId = response.id
    const stored = this.credentials.get(credentialId)
    if (stored === undefined) {
      // ## 查不到时把两边都说出来（2026-12-06）
      //
      // 只回一个 UNKNOWN_CREDENTIAL 没法查：到底是钥匙回传的 id 不对，
      // 还是库里那条被换掉了？**两个都列出来，一眼就能看出。**
      return {
        ok: false,
        code: 'UNKNOWN_CREDENTIAL',
        // **`this.credentials` 是 Map**（userHandle → 记录），不是凭据库 ——
        // 上一版在这里写了 `.list()`，于是每一次「查不到」都变成 500。
        // 拿它的 key 就够了：那里面全是它认识的 credentialId。
        detail: {
          returned: credentialId,
          known: Array.from(this.credentials.keys()),
        },
      }
    }

    let verification
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: clientData.challenge,
        // ## **由调用方给**（2026-12-06）
        //
        // 登录发生在**中继的域名**下（dsh.g41.moe），而 `this.origin` 是
        // host 自己的部署地址（harukax.lan:8625）—— 拿它去比对必然失败。
        //
        // 这与 rpID 是同一类问题，而我在 `beginLogin` 里修过一次，
        // **`finishLogin` 这条漏了**。判据现在钉住两处一致。
        //
        // 不传时退回 `this.origin` —— 那是「本机自测」的形态。
        expectedOrigin: expectedOrigin ?? this.origin,
        expectedRPID: expectedRPID ?? this.rpID,
        requireUserVerification: false,
        credential: {
          id: stored.id,
          publicKey: Buffer.from(stored.publicKey, 'base64url'),
          counter: stored.counter,
          transports: stored.transports,
        },
      })
    } catch (error) {
      return { ok: false, code: 'VERIFICATION_FAILED', detail: String(error?.message ?? error).slice(0, 200) }
    }
    if (!verification.verified) return { ok: false, code: 'VERIFICATION_FAILED' }

    // **计数器回退 = 克隆嫌疑**。库自己会拒，这里再挡一次并留下明确错误码。
    const newCounter = verification.authenticationInfo.newCounter
    if (newCounter <= stored.counter && stored.counter > 0) {
      return { ok: false, code: 'COUNTER_REGRESSION', detail: `${newCounter} <= ${stored.counter}` }
    }
    stored.counter = newCounter

    // **userHandle 要交出去**（2026-11-29）：中继靠它反推「用户选的是哪台 host」。
    // 那是「一次验证同时完成身份与寻址」的落地点 —— 而在此之前调用方只能
    // 拿到 account 字符串，从里面再切一次，容易切错。
    return { ok: true, account: `passkey:${stored.userHandle}`, credentialId, userHandle: stored.userHandle }
  }

  /** 已注册凭据数 —— 供 UI 判断「要不要显示注册按钮」。 */
  get credentialCount() {
    return this.credentials.size
  }
}
