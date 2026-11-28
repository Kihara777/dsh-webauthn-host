/**
 * Web 端 —— 侧栏底部一个入口，打开设备管理面板。
 *
 * ## 2026-11-28 为什么第一版没出现按钮
 *
 * 我照着自己的想象写了注册参数：
 *
 *     ctx.slots.register({ name: 'sidebar.footer.action', key: 'passkey.panel', order: 600 }, ...)
 *
 * 而能跑的那个插件（dsh-api-balance）写的是：
 *
 *     ctx.slots.register({ name: '...', id: 'api-balance', order: 10, locale: NS, inject: ... }, Component)
 *
 * **两处不同：字段是 `id` 不是 `key`；第二个参数是组件，不是元素。**
 * 槽不存在或参数对不上时，`inject` 静默失败 ——
 * 界面上什么都不会发生，而没有任何报错。**这种失败查起来最费时间。**
 *
 * ## 它有多小
 *
 * 只做一个按钮。面板本身是**一张独立页面**（挂在 `/api/passkey/panel`），
 * 不用 React 重画一遍列表 —— 那样两个界面会漂。
 *
 * ## 为什么用独立页面而不是浮层
 *
 * 管理面板里有「作废」这种不可逆动作。放在浮层里，用户容易误点外层
 * 就关掉，回来时不确定自己刚才做了什么。**整页更安全。**
 */

export const name = 'passkey-client'

export const inject = ['slots']

/** 侧栏底部那个按钮。 */
function PasskeyEntry(props) {
  const react = globalThis.React
  if (react === undefined) return null
  return react.createElement(
    'button',
    {
      type: 'button',
      // 与宿主同款外观：继承主题，不自己定色。
      className: props?.className,
      title: '安全密钥',
      onClick: () => {
        // **新开一页**：管理面板是整页，不是浮层。
        globalThis.open?.('/api/passkey/panel', '_blank', 'noopener')
      },
    },
    '安全密钥',
  )
}

export function apply(ctx) {
  ctx.slots.inject('sidebar.footer.action', () =>
    ctx.slots.register(
      {
        name: 'sidebar.footer.action',
        id: 'passkey',
        order: 600,
      },
      PasskeyEntry,
    ))
}
