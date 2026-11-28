/**
 * Web 端 —— 侧栏底部一个入口，打开设备管理面板。
 *
 * ## 它有多小
 *
 * 只做一个按钮。**面板本身是一张独立页面**（挂在 `/api/passkey/panel`），
 * 不用 React 重画一遍列表 —— 那样两个界面会漂。
 *
 * ## 为什么用独立页面而不是浮层
 *
 * 管理面板里有「作废」这种不可逆动作。放在浮层里，用户容易误点外层
 * 就关掉，回来时不确定自己刚才做了什么。**整页更安全。**
 */

export const name = 'passkey-client'

export const inject = {
  required: ['slots'],
  optional: ['locale'],
}

export function apply(ctx) {
  const t = (key, fallback) => ctx.locale?.t?.(`passkey:${key}`) ?? fallback ?? key

  ctx.slots.inject('sidebar.footer.action', () =>
    ctx.slots.register(
      { name: 'sidebar.footer.action', key: 'passkey.panel', order: 600 },
      (props) =>
        // 不引入框架依赖：这里只需要一个能点的按钮。
        // **图标用文字代替**：多引一个图标依赖不值得，而这一行本来就有文字。
        globalThis.React?.createElement
          ? globalThis.React.createElement(
            'button',
            {
              type: 'button',
              // 与宿主同款外观：继承主题，不自己定色。
              className: props?.className ?? undefined,
              title: t('panel.open', 'Passkey devices'),
              onClick: () => {
                // **新开一页**：管理面板是整页，不是浮层。
                globalThis.open?.('/api/passkey/panel', '_blank', 'noopener')
              },
            },
            t('panel.open', 'Passkey devices'),
          )
          : null,
    ))
}
