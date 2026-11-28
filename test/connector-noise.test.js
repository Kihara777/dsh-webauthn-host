/**
 * Noise IK 握手：**用上游的金标准向量验，不自己造数据**。
 *
 * ## 为什么这条测试最要紧
 *
 * 整条 host 连接链路里，只有 Noise 握手是**字节级对齐**的 ——
 * 一个 nonce、一个 prologue 对不上，连接就不通，而两端都只表现为
 * 「连不上」。**没有向量，就没有任何东西能告诉我差在哪。**
 *
 * 向量来自上游 `fixtures/crypto/v1/noise-ik.json`（同一个 crypto 包自己的测试用它）。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import {
  NoiseIkSession,
  createNoisePrologue,
  fromBase64Url,
  toBase64Url,
} from '../vendor/crypto/dist/index.js'


/**
 * 把向量里那条临时私钥喂进 RNG。
 *
 * **没有它这条测试就没有意义**：握手每次抽新随机数，往来的密文自然不同，
 * 而比对失败会被误读成「实现不对」。上游测试里的 `ephemeralPrivateKeyRandom`
 * 干的是同一件事（前 16 字节 + 剩余，用完标记）。
 */
function ephemeralRandom(ephemeralBase64url) {
  const expected = fromBase64Url(ephemeralBase64url)
  let offset = 0
  return {
    read(length) {
      if (offset + length > expected.byteLength) throw new Error('ephemeral key exhausted')
      const slice = expected.subarray(offset, offset + length)
      offset += length
      return Uint8Array.from(slice)
    },
  }
}

const FIXTURE = '/tmp/dsr-src/fixtures/crypto/v1/noise-ik.json'

/** 向量文件在用一条固定会话跑一整套握手 + 传输。 */
function loadVector() {
  const raw = JSON.parse(readFileSync(FIXTURE, 'utf8'))
  return raw.vectors[0]
}

test('Noise IK 握手 + 传输，与上游向量逐字节一致', () => {
  const v = loadVector()
  const initiator = new NoiseIkSession({
    role: 'initiator',
    localPrivateKey: v.staticKeys.initiator.privateKey,
    localPublicKey: v.staticKeys.initiator.publicKey,
    remotePublicKey: v.staticKeys.responder.publicKey,
    prologue: createNoisePrologue(v.prologue.connectionId, v.prologue.hostDeviceId, v.prologue.clientDeviceId),
    random: ephemeralRandom(v.ephemeralPrivateKeys.initiator).read,
  })
  const responder = new NoiseIkSession({
    role: 'responder',
    localPrivateKey: v.staticKeys.responder.privateKey,
    localPublicKey: v.staticKeys.responder.publicKey,
    remotePublicKey: v.staticKeys.initiator.publicKey,
    prologue: createNoisePrologue(v.prologue.connectionId, v.prologue.hostDeviceId, v.prologue.clientDeviceId),
    random: ephemeralRandom(v.ephemeralPrivateKeys.responder).read,
  })

  // ① 握手报文逐个比对
  const steps = [v.handshake.message1, v.handshake.message2]
  for (const [index, step] of steps.entries()) {
    const from = step.sender === 'initiator' ? initiator : responder
    const to = step.sender === 'initiator' ? responder : initiator
    const out = from.writeHandshake(fromBase64Url(step.payload))
    assert.equal(toBase64Url(out), step.message, `第 ${index + 1} 条握手报文不一致`)
    to.readHandshake(out)
  }

  assert.equal(initiator.complete, true, 'initiator 握手未完成')
  assert.equal(responder.complete, true, 'responder 握手未完成')

  // ② 传输报文（这才是「握完能不能通」的证据）
  for (const [index, step] of v.transport.entries()) {
    const from = step.sender === 'initiator' ? initiator : responder
    const to = step.sender === 'initiator' ? responder : initiator
    const ciphertext = from.encrypt(fromBase64Url(step.plaintext))
    assert.equal(toBase64Url(ciphertext), step.ciphertext, `第 ${index + 1} 条密文不一致`)
    const plaintext = to.decrypt(ciphertext)
    assert.equal(toBase64Url(plaintext), step.plaintext, `第 ${index + 1} 条解密结果不一致`)
  }
})

test('prologue 不同则握手失败 —— 会话绑定是硬的', () => {
  const v = loadVector()
  const initiator = new NoiseIkSession({
    role: 'initiator',
    localPrivateKey: v.staticKeys.initiator.privateKey,
    localPublicKey: v.staticKeys.initiator.publicKey,
    remotePublicKey: v.staticKeys.responder.publicKey,
    prologue: createNoisePrologue('conn-a', v.prologue.clientDeviceId, v.prologue.hostDeviceId),
  })
  const responder = new NoiseIkSession({
    role: 'responder',
    localPrivateKey: v.staticKeys.responder.privateKey,
    localPublicKey: v.staticKeys.responder.publicKey,
    remotePublicKey: v.staticKeys.initiator.publicKey,
    // **故意换一个 connectionId**
    prologue: createNoisePrologue('conn-b', v.prologue.clientDeviceId, v.prologue.hostDeviceId),
  })
  const first = initiator.writeHandshake()
  // **炸在哪一步是有信息的**：prologue 不同 → 会话密钥不同 →
  // responder 在**解第一条报文**时就失败了（加密 static 解不开）。
  // 所以断言放在 responder 这一侧，而不是「等回复再炸」。
  assert.throws(() => responder.readHandshake(first), 'prologue 不同却读进去了')
})
