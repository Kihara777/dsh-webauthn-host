window.__ModuleLoader__.load({
  id: "@kihara777/dsh-passkey",
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

    /**
     * dsh-passkey —— 浏览器端。
     *
     * ## 这个包装是必需的（2026-11-28 踩到）
     *
     * 第一版我写的是裸 ESM（`export function apply`），**加载器不认，
     * 静默跳过** —— 界面上什么都不出现，也没有任何报错。
     *
     * 能跑的那个插件（dsh-api-balance）用的是
     * `window.__ModuleLoader__.load({ id, factory })` 这个形态。
     */
    const React = require("react");

    /**
     * 侧栏底部那个按钮。
     *
     * 只做一个入口 —— 面板本身是一张**独立整页**（`/api/passkey/panel`），
     * 不在 React 里重画一遍列表：那样两个界面会漂。
     *
     * **为什么整页而不是浮层**：面板里有「作废」这种不可逆动作，
     * 浮层容易误点外层就关掉，回来时不确定自己刚才做了什么。
     */
    function PasskeyEntry(props) {
      return React.createElement(
        "button",
        {
          type: "button",
          className: props?.className,
          title: "安全密钥",
          onClick: () => {
            globalThis.open?.("/api/passkey/panel", "_blank", "noopener");
          },
        },
        "安全密钥",
      );
    }

    function apply(ctx) {
      ctx.slots.inject("sidebar.footer.action", () =>
        ctx.slots.register(
          {
            name: "sidebar.footer.action",
            // **字段是 id 不是 key** —— 第一版我写成 key，槽不认，
            // 静默失败。
            id: "passkey",
            order: 600,
          },
          PasskeyEntry,
        ),
      );
    }

    exports.PasskeyEntry = PasskeyEntry;
    exports.apply = apply;
    exports.inject = ["slots"];
    return module.exports;
  },
});
