export const styles = `
:root{font-family:Arial,"Noto Sans Hebrew",sans-serif;color:#17262c;background:#f4f6f5;line-height:1.5}
*{box-sizing:border-box}body{margin:0}a{color:#0f6b4c}button,input,select,textarea{font:inherit}
button{cursor:pointer}.shell{display:grid;grid-template-columns:220px minmax(0,1fr);min-height:100vh}
aside{background:#fff;border-inline-end:1px solid #d5dfda;padding:24px 18px}
nav{display:grid;gap:6px}nav a{padding:8px 10px;border-radius:8px;text-decoration:none;color:#3d524c;font-weight:600}
nav a[aria-current=page],nav a:hover{background:#e7f3ec;color:#0f6b4c}
main{padding:28px 32px 64px;max-width:1100px}h1{font-size:28px;margin:0 0 8px}h2{font-size:18px;margin:0 0 12px}
.muted{color:#5c6f75}.he{font-size:14px}.card{background:#fff;border:1px solid #d5dfda;border-radius:12px;padding:18px;margin:16px 0}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:8px 10px;border-bottom:1px solid #e6eeea;text-align:start;vertical-align:top}
th{color:#5c6f75;font-size:12px}code,.ltr{direction:ltr;unicode-bidi:embed;font-family:ui-monospace,monospace}
label{display:block;font-weight:700;font-size:14px;margin-bottom:4px}
input,select,textarea{width:100%;padding:8px 10px;border:1px solid #b7c7c0;border-radius:8px;background:#fff}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:12px 0}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button,.btn{background:#0f6b4c;color:#fff;border:0;border-radius:8px;padding:8px 14px;font-weight:700;text-decoration:none;display:inline-block}
button.secondary,.btn.secondary{background:#fff;color:#0f6b4c;border:1px solid #b7c7c0}
button.warn{background:#8d2f24}.error{background:#fff1ee;border:1px solid #e4b2ab;color:#8d2f24;padding:10px 12px;border-radius:8px}
.ok{background:#e8f6ee;border:1px solid #b7dcc6;padding:10px 12px;border-radius:8px}
.token{font-size:16px;padding:12px;background:#f6f8f7;border-radius:8px;overflow-wrap:anywhere}
.login{max-width:420px;margin:8vh auto;background:#fff;border:1px solid #d5dfda;border-radius:12px;padding:28px}
.badge{font-size:12px;font-weight:700;padding:2px 8px;border-radius:99px;background:#e7f3ec;color:#0f6b4c}
.badge.off{background:#f6e6e4;color:#8d2f24}.scroll{overflow:auto}
@media(max-width:800px){.shell{display:block}aside{border-inline-end:0;border-bottom:1px solid #d5dfda}nav{display:flex;gap:4px;overflow:auto}main{padding:18px}}
`;
