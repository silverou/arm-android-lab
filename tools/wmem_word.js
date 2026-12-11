'use strict';
/*
 * Catch the shell's self-modifying .text write. The payload imports mprotect /
 * memcpy; hook both on entry and on leave, logging caller LR and the ranges.
 * The caller that makes the poison br executable is the code we need to patch.
 */
var OUT = '/data/user/0/com.hongen.app.word/files/wmem_out.txt';
function w(t) {
  try { var f = new File(OUT, 'a'); f.write(t + '\n'); f.flush(); f.close(); } catch (e) {}
}
var done = {};
function hookFn(name, onenter, onleave) {
  var p = null;
  try { p = Module.getGlobalExportByName(name); } catch (e) {}
  if (!p) { w('NOFN ' + name); return; }
  try {
    Interceptor.attach(p, {
      onEnter: function (a) {
        try { onenter(a, this); } catch (e) { w('ENTER_ERR ' + name + ' ' + e); }
      },
      onLeave: function (r) {
        try { onleave(r, this); } catch (e) { w('LEAVE_ERR ' + name + ' ' + e); }
      }
    });
    w('HOOK ' + name + ' ' + p);
  } catch (e) { w('HOOK_ERR ' + name + ' ' + e); }
}
hookFn('mprotect', function (a, ctx) {
  var n = (ctx.returnAddress || ptr(0)).toString();
  if (!done[n]) { done[n] = 1; w('MPROTECT lr=' + n + ' addr=' + a[0] + ' len=' + a[1] + ' prot=' + a[2]); }
}, function (r, ctx) {});
hookFn('memcpy', function (a, ctx) {
  var n = (ctx.returnAddress || ptr(0)).toString();
  var m = Process.findModuleByName('l449ca416.so');
  if (!m) return;
  var dst = ptr(a[0]);
  if (dst.compare(m.base) >= 0 && dst.compare(m.base.add(m.size)) < 0) {
    if (!done[n]) { done[n] = 1; w('MEMCPY_TO_SHELL lr=' + n + ' dst=' + dst + ' src=' + a[1] + ' len=' + a[2]); }
  }
}, function (r, ctx) {});
hookFn('mmap', function (a, ctx) {
  var n = (ctx.returnAddress || ptr(0)).toString();
  if (!done[n]) { done[n] = 1; w('MMAP lr=' + n + ' len=' + a[1] + ' prot=' + a[2] + ' flags=' + a[3]); }
}, function (r, ctx) {});
w('WMEM_READY');
