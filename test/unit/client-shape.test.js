/**
 * client.js 的**形态**判据。
 *
 * 2026-11-28：第一版写成裸 ESM（export function apply），加载器不认，
 * **静默跳过** —— 界面上什么都没出现，也没有任何报错。
 *
 * 「跑了没反应」和「根本没跑」在用户那边长得一样。所以这里盯形态。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const code = readFileSync(new URL('../../client.js', import.meta.url), 'utf8')

test('用模块加载器的包装形态', () => {
  assert.ok(code.includes('window.__ModuleLoader__.load('), '缺少 __ModuleLoader__.load 包装')
})

test('factory 返回 module.exports', () => {
  assert.ok(code.includes('factory: (require) =>'), '缺少 factory')
  assert.ok(code.includes('return module.exports'), 'factory 没有返回 module.exports')
})

test('id 与包名一致', () => {
  assert.ok(code.includes('id: "@kihara777/dsh-webauthn-host"'), 'id 与包名不一致')
})

test('导出 apply 与 inject', () => {
  assert.ok(code.includes('exports.apply'), '没有导出 apply')
  assert.ok(code.includes('exports.inject'), '没有导出 inject')
})

test('不写裸 ESM 导出', () => {
  // **判据要跳过注释** —— 第一版把「不能出现 export function」这句话本身
  // 写进了注释里，于是测试红了，而红的原因是我在解释为什么不能这么写。
  // 那种红会让人把判据改宽，而改宽之后就再也抓不到真问题。
  const stripped = code
    .split('\n')
    .filter((line) => !line.trim().startsWith('*') && !line.trim().startsWith('//'))
    .join('\n')
  for (const form of ['export function', 'export const', 'export default']) {
    assert.ok(!stripped.includes(form), '出现了裸 ESM 导出：' + form)
  }
})

test('槽注册用 id 不是 key', () => {
  assert.ok(code.includes('id: "passkey"') || code.includes("id: 'passkey'"), '槽注册缺 id')
})

test('脚本能通过语法检查', () => {
  assert.doesNotThrow(() => new Function(code))
})

test('用宿主的 CSS 变量，不写死颜色', () => {
  // 写死颜色在深色/浅色切换时会瞎。
  assert.ok(code.includes('var(--dsw-'), '没有使用宿主设计令牌')
  // 允许 currentColor 与 transparent —— 那两个跟着上下文走。
  for (const hard of ['#fff', '#000', 'rgb(', 'color:white', 'color:black']) {
    assert.ok(!code.includes(hard), '写死了颜色：' + hard)
  }
})

test('用上槽给的 wide —— 否则展开态是一排小方块', () => {
  assert.ok(code.includes('props?.wide') || code.includes('props.wide'), '没有读 props.wide')
})

test('**入口打开的是现有路径** —— 改了路由就必须一起改这里', () => {
  // 2026-12-02 实机踩到：路径统一到 /api/webauthn/ 之后，
  // client.js 里那个 globalThis.open 还指着 /api/passkey/panel，
  // 于是点侧栏按钮得到一页 "not found"。
  //
  // **这条测试的价值在于它比对的是「两边」**：路由注册的地方与入口打开的地方。
  const client = readFileSync(new URL('../../client.js', import.meta.url), 'utf8')
  const index = readFileSync(new URL('../../index.js', import.meta.url), 'utf8')

  // 从 index.js 里取出面板路由的 path
  const registered = /path: '(\/api\/webauthn\/panel)'/.exec(index)
  assert.ok(registered !== null, 'index.js 里没找到面板路由')
  const panelPath = registered[1]

  // client.js 里那个 open 必须指向同一个
  assert.ok(client.includes(`"${panelPath}"`), `入口打开的不是 ${panelPath}`)
  // **旧路径不该还留着** —— 留着就说明有一处没跟上
  assert.equal(client.includes('/api/passkey'), false, 'client.js 里还有旧路径')
})

test('**凭据库要在 hostId 之前建** —— 顺序反了插件整块不加载', () => {
  // 2026-12-04 实机踩到：`const hostId = … credentials.getHostId()` 写在
  // `const credentials = new HostCredentialStore(...)` 之前 →
  // `Cannot access 'credentials' before initialization`。
  //
  // **那个错误由 dsh 的 loader 记在日志里，插件整块不加载**，
  // 而表现是「页面 404」——看起来像路由问题，查了两小时。
  const src = readFileSync(new URL('../../index.js', import.meta.url), 'utf8')
  const credAt = src.indexOf('const credentials = new HostCredentialStore')
  const hostAt = src.indexOf('credentials.getHostId()')
  assert.ok(credAt > 0, '没找到凭据库的声明')
  assert.ok(hostAt > 0, '没找到 getHostId 调用')
  assert.ok(credAt < hostAt, 'hostId 在凭据库之前取 —— 会 ReferenceError')
})
