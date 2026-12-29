export const styles = `
.branch-dialog { position:fixed; inset:auto; margin:0; width:min(310px,calc(100vw - 16px)); max-height:calc(100vh - 16px); padding:0; background:var(--card); color:var(--ink); border:1px solid var(--line); border-radius:14px; box-shadow:var(--shadow); }
.branch-dialog::backdrop { background:rgb(27 43 40 / 18%); }
.branch-dialog form { display:grid; gap:6px; padding:16px; }
.branch-dialog strong { overflow-wrap:anywhere; font-size:1.1rem; }
.branch-dialog p { margin:0 0 8px; font-size:.9rem; }
.branch-dialog button { text-align:start; color:var(--ink); background:var(--paper); border:0; }
.branch-dialog button[value=read] { color:var(--accent); background:var(--accent-soft); }
.branch-dialog button[value=block] { color:var(--danger); background:var(--danger-soft); }
.branch-dialog button:is(:hover,:focus-visible), .priv-leaf > .priv-row:focus-visible { outline:2px solid var(--accent); }

:root {
  color-scheme: light;
  --ink: #1c2430;
  --muted: #5c6b66;
  --line: #e4ddd2;
  --paper: #f6f3ec;
  --card: #fffdf9;
  --accent: #0c6b52;
  --accent-ink: #ffffff;
  --accent-soft: #e5f4ee;
  --danger: #8d2f24;
  --danger-soft: #fdecea;
  --warn: #8a4b08;
  --warn-soft: #fff4e5;
  --ok: #0c6b52;
  --ok-soft: #e5f4ee;
  --side: #1b2b28;
  --side-ink: #f4f1ea;
  --shadow: 0 1px 2px rgba(28, 36, 48, 0.04), 0 8px 24px rgba(28, 36, 48, 0.04);
  font-family: "Segoe UI", "Arial Hebrew", "Noto Sans Hebrew", Arial, sans-serif;
  color: var(--ink);
  background: var(--paper);
  line-height: 1.5;
}
* { box-sizing: border-box }
[hidden] { display: none !important }
body { margin: 0 }
a { color: var(--accent) }
button, input, select, textarea { font: inherit; color: inherit }
button, .btn { cursor: pointer }
code, .code, .ltr { direction: ltr; unicode-bidi: isolate; font-family: ui-monospace, "Cascadia Mono", "Segoe UI Mono", monospace }
.skip {
  position: absolute; inset-inline-start: 12px; top: -40px; background: #fff; padding: 8px 12px; z-index: 2;
}
.skip:focus { top: 12px }

.shell { display: grid; grid-template-columns: 240px minmax(0, 1fr); min-height: 100vh }
aside {
  background: var(--side); color: var(--side-ink); padding: 28px 18px;
  display: flex; flex-direction: column; gap: 18px;
}
.brand { font-weight: 750; font-size: 18px; letter-spacing: -0.02em }
.brand span { display: block; font-weight: 500; font-size: 13px; color: #c9ddd4; margin-top: 4px; max-width: 18ch }
aside nav { display: grid; gap: 4px }
aside nav a {
  color: #d7efe4; text-decoration: none; font-weight: 650; padding: 8px 10px; border-radius: 8px;
}
aside nav a[aria-current=page], aside nav a:hover { background: rgba(255,255,255,0.08); color: #fff }
.side-note { color: #c9ddd4; font-size: 13px; margin-top: auto }

main { padding: 28px 32px 72px; max-width: 1080px }
h1 { font-size: 32px; line-height: 1.15; letter-spacing: -0.03em; margin: 0 0 8px }
h2 { font-size: 18px; margin: 0 0 8px }
h3 { font-size: 16px; margin: 0 0 6px }
p { margin: 0 0 10px }
.lede { font-size: 16px; color: var(--muted); max-width: 62ch }
.muted { color: var(--muted) }
.who { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 16px }

.topbar { display: flex; justify-content: flex-end; align-items: center; gap: 10px; margin-bottom: 8px }
.topbar form { margin: 0 }

.card, .login {
  background: var(--card); border: 1px solid var(--line); border-radius: 16px;
  padding: 18px 18px 16px; margin: 16px 0; box-shadow: var(--shadow);
}
.login { max-width: 440px; margin: 10vh auto; padding: 28px }
.login h1 { font-size: 28px }

.steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 16px 0 }
.step { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 14px; text-decoration: none; color: inherit }
.step:hover { border-color: #b7d7cb }
.step b { display: block; color: var(--accent); font-size: 13px; margin-bottom: 4px }
.counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px }
.count { display: block; text-decoration: none; color: inherit }
.count strong { display: block; font-size: 28px; letter-spacing: -0.03em }
.count strong.status { font-size: 20px; line-height: 1.3 }

.outcome { background: var(--accent-soft); border: 1px solid #c6e4d8; border-radius: 16px; padding: 16px 18px; margin: 16px 0 }
.outcome h2 { margin-bottom: 4px }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 12px }
.split ul, .plain-list { margin: 6px 0 0; padding-left: 18px }
.split li, .plain-list li { margin: 4px 0 }
.notes { margin-top: 10px }
.notes li { color: var(--muted); font-size: 14px }

table { width: 100%; border-collapse: collapse; font-size: 14px }
th, td { padding: 10px 8px; border-bottom: 1px solid var(--line); text-align: start; vertical-align: top }
th { color: var(--muted); font-size: 12px; font-weight: 700; letter-spacing: 0.02em }
.scroll { overflow: auto }

label.field { display: block; font-weight: 700; font-size: 14px; margin: 0 0 4px }
input[type=text], input[type=search], input[type=password], input:not([type]), select, textarea {
  width: 100%; padding: 9px 11px; border: 1px solid #cfc6b8; border-radius: 10px; background: #fff;
}
input:focus, select:focus, textarea:focus, button:focus-visible, a:focus-visible {
  outline: 3px solid rgba(12, 107, 82, 0.35); outline-offset: 1px;
}
.row { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 12px 0 }
.actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center }
button, .btn {
  background: var(--accent); color: var(--accent-ink); border: 0; border-radius: 10px;
  padding: 8px 14px; font-weight: 700; text-decoration: none; display: inline-block;
}
button.secondary, .btn.secondary { background: #fff; color: var(--accent); border: 1px solid #cfc6b8 }
button.warn, .btn.warn { background: var(--danger) }
button:disabled { opacity: 0.6 }
button.toggle {
  border-radius: 999px; min-width: 7rem; padding: 6px 14px; text-align: center;
  white-space: nowrap; flex: 0 0 auto; align-self: center;
}
button.toggle.on, button.toggle.shown {
  background: var(--accent); color: var(--accent-ink); border: 1px solid var(--accent);
}
button.toggle.off {
  background: #fff; color: var(--muted); border: 1px solid #cfc6b8; font-weight: 650;
}
button.toggle.hidden {
  background: var(--warn-soft); color: var(--warn); border: 1px solid #e6c89a;
}
button.toggle[aria-busy="true"] { opacity: 0.72 }
button.pill {
  background: #fff; color: var(--ink); border: 1px solid #cfc6b8;
  border-radius: 999px; padding: 6px 12px; font-weight: 650;
}
button.pill.on { background: var(--accent); color: var(--accent-ink); border-color: var(--accent) }
.saved-flag { color: var(--ok); font-size: 13px; font-weight: 650; align-self: center }
.toggle-error { margin-top: 8px }

.kinds { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; margin: 12px 0 }
.kinds a {
  display: block; text-decoration: none; color: inherit; background: #fff; border: 1px solid var(--line);
  border-radius: 12px; padding: 12px;
}
.kinds a strong { display: block }
.kinds a[aria-current=page] { border-color: var(--accent); background: var(--accent-soft) }

.choices { display: grid; gap: 8px; max-height: 360px; overflow: auto; padding: 2px }
.choice {
  display: flex; gap: 10px; align-items: flex-start; background: #fff; border: 1px solid var(--line);
  border-radius: 12px; padding: 10px 12px; font-weight: 500;
}
.choice strong { display: block }
.choice small { display: block; color: var(--muted); font-weight: 500 }
.choice.risk { background: var(--warn-soft); border-color: #f0d7b4 }
.choice input { margin-top: 4px }
fieldset { border: 0; padding: 0; margin: 12px 0 }
legend { font-weight: 750; padding: 0; margin-bottom: 8px }

.starters { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px }
.starters form { margin: 0 }
.badge {
  font-size: 12px; font-weight: 750; padding: 2px 8px; border-radius: 99px;
  background: var(--accent-soft); color: var(--accent);
}
.badge.off { background: var(--danger-soft); color: var(--danger) }
.badge.warn { background: var(--warn-soft); color: var(--warn) }
.error, .ok, .confirm {
  padding: 12px 14px; border-radius: 12px; margin: 12px 0;
}
.error { background: var(--danger-soft); border: 1px solid #f0c2bc; color: var(--danger) }
.ok { background: var(--ok-soft); border: 1px solid #b7dcc6; color: #145743 }
.confirm { background: var(--warn-soft); border: 1px solid #f0d7b4 }
.token {
  font-size: 16px; line-height: 1.4; padding: 14px 16px; background: #1b2b28; color: #f4f1ea;
  border-radius: 10px; overflow-wrap: anywhere; direction: ltr; unicode-bidi: isolate;
}
input::placeholder, textarea::placeholder { color: #8a8478 }
details.card > summary, details > summary { cursor: pointer; font-weight: 750 }
.stack.screen { margin: 10px 0 }
.stack.screen > details { margin-top: 6px; padding: 8px 12px; background: #fff; border: 1px solid var(--line); border-radius: 12px }
.stack.screen > details > summary { margin-bottom: 8px }
.stack.screen .stack { padding-inline-start: 12px }
.people-tools { display: grid; gap: 10px; margin: 4px 0 14px }
.screen-finder { margin: 0; max-width: 28rem }
.priv-tools { display: grid; gap: 12px; margin: 8px 0 14px }
.priv-legend {
  display: flex; flex-wrap: wrap; gap: 8px 16px; list-style: none; margin: 0; padding: 10px 12px;
  background: #fff; border: 1px solid var(--line); border-radius: 12px; font-size: 13px;
}
.priv-legend li { display: flex; align-items: center; gap: 6px }
.priv-actions { display: flex; flex-wrap: wrap; gap: 10px 16px; align-items: center }
.priv-tree {
  background: #fff; border: 1px solid var(--line); border-radius: 12px; padding: 8px 6px 10px;
}
.priv-node { margin: 0 }
.priv-children { padding-inline-start: 18px; border-inline-start: 1px dashed #e0b7d4; margin-inline-start: 11px }
.priv-row {
  display: flex; align-items: center; justify-content: flex-start; gap: 8px;
  padding: 6px 8px; border-radius: 8px;
}
.priv-row:hover { background: #f7f1ea }
.priv-row-main { display: flex; align-items: flex-start; gap: 8px; min-width: 0; flex: 1 1 auto }
.priv-head {
  display: flex; align-items: flex-start; justify-content: flex-start; gap: 8px;
}
.priv-head > .priv-toggle { margin-top: 4px }
.priv-head > details.priv-screen { flex: 1 1 auto; min-width: 0 }
.priv-head > .priv-toggle { margin-inline-start: auto }
.priv-name { min-width: 0 }
.priv-name strong { display: block }
.priv-name small { display: block; color: var(--muted); font-weight: 500 }
.priv-ceiling { color: #1d4f91 !important }
.priv-lock { color: var(--danger) !important; font-weight: 650 !important }
.priv-manual { color: var(--warn) !important }
.priv-mark {
  flex: 0 0 auto; width: 1.35rem; height: 1.35rem; border-radius: 4px;
  display: inline-flex; align-items: center; justify-content: center;
  font-weight: 800; font-size: 12px; line-height: 1; font-family: ui-monospace, "Cascadia Mono", monospace;
}
.priv-mark.w { background: #e5f4ee; color: #0c6b52 }
.priv-mark.r { background: #e7f0fb; color: #1d4f91 }
.priv-mark.x { background: #fdecea; color: #8d2f24 }
.priv-mark.mixed { background: #fde8f2; color: #b4236a }
.priv-toggle { margin: 0; margin-inline-start: auto; flex: 0 0 auto }
.priv-leaf > .priv-row { cursor: default }
details.priv-node > summary { cursor: pointer; font-weight: 650; list-style: none }
details.priv-node > summary::-webkit-details-marker { display: none }
details.priv-node > summary::before {
  content: "+"; display: inline-flex; width: 1.1rem; justify-content: center;
  color: var(--muted); font-weight: 800; flex: 0 0 auto;
}
details.priv-node[open] > summary::before { content: "–" }
details.priv-screen > summary { display: flex; justify-content: flex-start }
.priv-columns { margin: 4px 8px 10px 28px }
.priv-columns > summary { font-weight: 650; color: var(--muted) }
.people-tools p { margin: 0 }
.pills { display: flex; flex-wrap: wrap; gap: 8px }
.count-line { font-size: 13px }
.settings-footer {
  display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 16px 28px;
}
.settings-footer form.access-form { flex: 1 1 280px; min-width: min(100%, 280px); margin: 0 }
.settings-footer form.access-form > .actions { margin: 0 }
.account-switch { flex: 0 0 auto; margin: 0 }
.account-switch .actions,
.account-switch form { margin: 0 }
form.token-issue {
  align-items: end; margin-top: 16px; grid-template-columns: repeat(3, minmax(0, 1fr));
}
form.token-issue > p { margin: 0 }
form.token-issue .actions button { width: 100%; min-height: 44px }
.crumbs { margin: 0 0 8px; color: var(--muted) }
.crumbs a { font-weight: 650 }
pre.detail {
  white-space: pre-wrap; overflow-wrap: anywhere; background: #f6f3ec; padding: 8px; border-radius: 8px;
  direction: ltr; unicode-bidi: isolate; font-size: 12px;
}
.empty { padding: 8px 0; color: var(--muted) }

@media (max-width: 860px) {
  .shell { display: block }
  aside { padding: 16px }
  aside nav { display: flex; gap: 4px; overflow: auto }
  .side-note { margin-top: 8px }
  main { padding: 16px 16px 48px }
  h1 { font-size: 26px }
  .split { grid-template-columns: 1fr }
  form.token-issue { grid-template-columns: 1fr }
  .settings-footer { display: grid; align-items: stretch }
  .account-switch { padding-top: 12px; border-top: 1px solid var(--line) }
  thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0) }
  table, tbody, tr, td { display: block; width: 100% }
  tr { padding: 8px 0; border-bottom: 1px solid var(--line) }
  td { border: 0; padding: 2px 0 }
  td[data-label]::before {
    content: attr(data-label);
    display: block;
    font-size: 11px;
    font-weight: 750;
    color: var(--muted);
    letter-spacing: 0.02em;
  }
}
`;
