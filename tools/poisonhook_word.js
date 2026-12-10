'use strict';
/*
 * Capture the poison branch target at module.base + 0x155974 / 0x39c2a8.
 * Those are `br x0` inside opaque-arithmetic chains that subtract 0x51 and
 * 0x28 from a stack-loaded value; x0 at the branch is 0xdead2003 or
 * 0xdead5019. Intercept there (before the jump into unmapped memory) and
 * log all registers plus 64 bytes at sp, so we can identify the source of
 * the value instead of hunting more constants statically.
 */
var OFFS = [0x155974, 0x39c2a8, 0x12fb00];
var hooked = [];

function describe(ctx, off, regs) {
  var info = { ev: 'poison_br', off: '0x' + off.toString(16) };
  regs.forEach(function (r) {
    try { info[r] = ctx[r].toString(); } catch (e) {}
  });
  try {
    var sp = ctx.sp;
    info.stack = Array.from(new Uint8Array(sp.readByteArray(64)))
      .map(function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  } catch (e) {}
  send(info);
}

function tryHook() {
  var m = null;
  try { m = Process.findModuleByName('l449ca416.so'); } catch (e) {}
  if (!m) return;
  OFFS.forEach(function (off) {
    if (hooked.indexOf(off) >= 0) return;
    try {
      var p = m.base.add(off);
      Interceptor.attach(p, {
        onEnter: function (args) {
          describe(this.context, off, ['x0','x1','x2','x3','x4','x5','x6','x7','x8','x9','x10','x11','x12','x13','x14','x15','x16','x17','x19','x20','lr','sp']);
        }
      });
      hooked.push(off);
      send({ ev: 'poison_hooked', off: '0x' + off.toString(16), addr: p.toString() });
    } catch (e) {
      send({ ev: 'poison_hook_err', off: '0x' + off.toString(16), e: String(e) });
    }
  });
}

var n = 0;
var poll = setInterval(function () {
  n++;
  tryHook();
  if (hooked.length === OFFS.length || n > 200) clearInterval(poll);
}, 5);
