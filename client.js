window.__ModuleLoader__.load({
  id: "@kihara777/dsh-webauthn-host",
  factory: (require) => {
    var module = { exports: {} };
    var exports = module.exports;
    Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

    /**
     * dsh-webauthn-host —— 浏览器端。
     *
     * ## 样式是怎么定的（2026-11-28）
     *
     * 第一版只给了一个裸 button，看起来是页面上一块没对齐的方块。
     *
     * 官方的 `sidebar.footer.action` 槽**管外围布局**，条目只该管自己。
     * 照着 `ds-harness-remote` 的做法（它是同位置上唯一能看的范例）：
     *
     *     图标态   36x36，圆角 var(--dsw-radius-md, 12px)，margin 4px 2px
     *     宽态     42px 高，左对齐带 6px 间隙
     *
     * **用宿主的 CSS 变量，不写死颜色** —— 主题切换时跟着走。
     */
    const React = require("react");

    const STYLE_ID = "dsh-webauthn-host-entry-style";
    const CSS = [
      // 槽给的是 flex 容器；条目固定 36 宽，不再被拉伸。
      ".dshPasskeyEntry{box-sizing:border-box;flex:none;width:36px;min-width:36px;display:block;margin:4px 2px}",
      // 图标态：正方形，宿主的圆角与次要前景色。
      ".dshPasskeyEntry button{box-sizing:border-box;width:36px;height:36px;min-height:36px;",
      "display:inline-flex;align-items:center;justify-content:center;padding:0;border:none;",
      "background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer;",
      "border-radius:var(--dsw-radius-md,12px)}",
      ".dshPasskeyEntry button:hover{background:var(--dsw-alias-interactive-bg-hover);",
      "color:var(--dsw-alias-label-primary)}",
      // 宽态：侧栏展开时是一行带文字的条目。
      ".dshPasskeyEntry.isWide{flex:0 1 auto;width:fit-content;min-width:36px;max-width:100%;height:42px}",
      ".dshPasskeyEntry.isWide button{width:auto;max-width:100%;height:42px;justify-content:flex-start;",
      "gap:var(--dsh-sidebar-label-gap,6px);",
      "padding:0 calc(var(--dsh-sidebar-row-padding,12px) - var(--dsh-sidebar-paint-inset,3px));",
      "font:inherit;font-size:var(--dsh-sidebar-label-size,13px)}",
      // 图标：钥匙形状，用 currentColor 跟着前景色走。
      ".dshPasskeyEntry svg{width:18px;height:18px;flex:none}",
    ].join("");

    /** 只装一次；重复注入会把同样的规则叠很多遍。 */
    function ensureStyle() {
      if (document.getElementById(STYLE_ID) !== null) return;
      const el = document.createElement("style");
      el.id = STYLE_ID;
      el.textContent = CSS;
      document.head.appendChild(el);
    }

    function KeyIcon() {
      return React.createElement(
        "svg",
        {
          viewBox: "0 0 24 24",
          fill: "none",
          stroke: "currentColor",
          strokeWidth: 1.8,
          strokeLinecap: "round",
          strokeLinejoin: "round",
          "aria-hidden": true,
        },
        [
          React.createElement("circle", { key: "c", cx: 8, cy: 8, r: 4 }),
          React.createElement("path", { key: "s", d: "M11 11l8 8" }),
          React.createElement("path", { key: "t", d: "M16 16l2-2" }),
          React.createElement("path", { key: "u", d: "M19 19l2-2" }),
        ],
      );
    }

    /**
     * 侧栏底部那个入口。
     *
     * 面板本身是一张**独立整页**（`/api/webauthn/panel`），不在 React 里
     * 重画一遍列表 —— 那样两个界面会漂。也正因为是整页，
     * 才适合放「作废」这种不可逆动作：浮层容易误点外层就关掉。
     */
    function PasskeyEntry(props) {
      ensureStyle();
      const wide = props?.wide === true;
      const open = () => globalThis.open?.("/api/webauthn/panel", "_blank", "noopener");
      return React.createElement(
        "div",
        { className: "dshPasskeyEntry" + (wide ? " isWide" : "") },
        React.createElement(
          "button",
          { type: "button", title: "安全密钥", "aria-label": "安全密钥", onClick: open },
          React.createElement(KeyIcon, null),
          // 宽态才显示文字；图标态只留图标与 title。
          wide ? React.createElement("span", null, "安全密钥") : null,
        ),
      );
    }

    function apply(ctx) {
      // 槽给的是 `{ wide }` —— 侧栏展开时是 true。**要用上它**，
      // 否则展开态会变成一排只有图标的小方块。
      ctx.slots.inject("sidebar.footer.action", () =>
        ctx.slots.register(
          {
            name: "sidebar.footer.action",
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
