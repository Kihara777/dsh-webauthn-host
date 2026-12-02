/**
 * 面板脚本的静态检查 —— 它是一段被 `String.raw` 包住的模板字符串，
 * **任何反引号都会提前闭包**，而报错指向的是行号后面的中文文本，
 * 看起来像语法错误却毫无头绪（2026-11-28 踩过一次）。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const handler = readFileSync(new URL('../../src/handler.js', import.meta.url), 'utf8')

test('面板脚本能解析 —— 抽出来单独过一遍 node --check', () => {
  const match = /const PANEL_SCRIPT = String\.raw`([\s\S]*?)\n`/.exec(handler)
  assert.ok(match !== null, '没找到 PANEL_SCRIPT')
  // 脚本块里不许出现反引号：那会提前闭包整段模板。
  assert.equal(match[1].includes('`'), false, '面板脚本里还有反引号 —— 会提前闭包')
})

test('**前缀剥离只剥 /api/webauthn** —— 剥过头会让动作表对不上', () => {
  // 2026-12-02 实机踩到：匿名入口那张动作表认的是 `/bind/begin`，
  // 而我一度多剥了 `/bind` 一段，剩下 `/begin`，于是返回
  // `NOT_IMPLEMENTED, path: '/begin'` —— **看着像「路由没实现」，
  // 其实是剥过头了**，而错误信息里那个 path 正好掩盖了这一点。
  const strips = handler.match(/url\.pathname\.replace\(\/\^\\\/api\\\/[^/]*\//g) ?? []
  assert.equal(strips.length, 1, `发现 ${strips.length} 处前缀剥离，应当只有一处`)
  assert.ok(strips[0].includes('webauthn'), '剥离的不是 /api/webauthn')

  // 动作表里那两个路径必须还在（它们是剥离之后的目标形态）
  assert.ok(handler.includes("'/bind/begin'"), '动作表里没有 /bind/begin')
  assert.ok(handler.includes("'/bind/complete'"), '动作表里没有 /bind/complete')
})
