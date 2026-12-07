'use strict';
/*
 * Syscall path tracer for word (com.hongen.app.word).
 * Logs path-based syscalls (open/openat/stat/readlink/getdents/pidfd...) plus
 * reads on fds that point into /proc or /sys, so we can see exactly which
 * evidence the shell inspects right before the 0xdead5019 poison jump.
 * Events stream to the host via send(); they survive process death.
 */

var t0 = Date.now();
function ts() { return Date.now() - t0; }
function pd(p) {
  try { return p.isNull() ? '<null>' : (p.readUtf8String() || ''); } catch (e) { return '<err>'; }
}
function interesting(p) {
  if (!p) return false;
  return p.indexOf('/proc') === 0 || p.indexOf('/sys') === 0 ||
         p.indexOf('/data/local/tmp') >= 0 || p.indexOf('/system/lib') >= 0 ||
         p.indexOf('/apex') === 0;
}
function ev(o) { try { send(o); } catch (e) {} }

var fdmap = {};
function hook(name, cb) {
  var addr = null;
  try { addr = Module.getGlobalExportByName(name); } catch (e) {}
  if (addr === null) { ev({ sc: 'miss', n: name }); return; }
  try {
    Interceptor.attach(addr, cb);
    ev({ sc: 'armed', n: name });
  } catch (e) { ev({ sc: 'err', n: name, e: String(e).slice(0, 80) }); }
}

hook('open', {
  onEnter: function (a) { this.p = pd(a[0]); this.t = ts(); },
  onLeave: function (r) { var fd = r.toInt32(); if (this.p && (interesting(this.p) || fd >= 0)) { if (fd >= 0) fdmap[fd] = this.p; if (interesting(this.p)) ev({ t: this.t, sc: 'open', p: this.p, fd: fd }); } }
});
hook('openat', {
  onEnter: function (a) { this.p = pd(a[1]); this.t = ts(); },
  onLeave: function (r) { var fd = r.toInt32(); if (this.p) { if (fd >= 0) fdmap[fd] = this.p; if (interesting(this.p)) ev({ t: this.t, sc: 'openat', p: this.p, fd: fd }); } }
});
['stat', 'lstat', 'access', 'readlink'].forEach(function (n) {
  hook(n, { onEnter: function (a) { var p = pd(a[0]); if (interesting(p)) ev({ t: ts(), sc: n, p: p }); } });
});
['newfstatat', 'statx', 'faccessat', 'faccessat2', 'readlinkat'].forEach(function (n) {
  hook(n, { onEnter: function (a) { var p = pd(a[1]); if (interesting(p)) ev({ t: ts(), sc: n, p: p }); } });
});
hook('getdents64', { onEnter: function (a) { var fd = a[0].toInt32(); var p = fdmap[fd] || ''; if (interesting(p)) ev({ t: ts(), sc: 'getdents64', fd: fd, p: p }); } });
hook('pidfd_open', { onEnter: function (a) { ev({ t: ts(), sc: 'pidfd_open', pid: a[0].toInt32() }); } });
hook('pidfd_getfd', { onEnter: function (a) { ev({ t: ts(), sc: 'pidfd_getfd', pidfd: a[0].toInt32(), fd: a[1].toInt32() }); } });

hook('read', {
  onEnter: function (a) {
    var fd = a[0].toInt32();
    var p = fdmap[fd];
    if (p && (p.indexOf('/proc') === 0 || p.indexOf('/sys') === 0)) {
      this.inf = true;
      ev({ t: ts(), sc: 'read', fd: fd, p: p, len: a[2].toInt32() });
    }
  }
});
hook('pread64', {
  onEnter: function (a) {
    var fd = a[0].toInt32();
    var p = fdmap[fd];
    if (p && (p.indexOf('/proc') === 0 || p.indexOf('/sys') === 0)) {
      ev({ t: ts(), sc: 'pread64', fd: fd, p: p, len: a[2].toInt32(), off: a[3].toInt32() });
    }
  }
});
hook('close', { onEnter: function (a) { var fd = a[0].toInt32(); if (fdmap[fd]) { ev({ t: ts(), sc: 'close', p: fdmap[fd] }); delete fdmap[fd]; } } });

// module snapshot at a few instants, to see what is actually mapped
var shot = 0;
var iv = setInterval(function () {
  shot++;
  try {
    var names = Process.enumerateModules().map(function (m) { return m.name; });
    ev({ t: ts(), shot: shot, n: names.length, mods: names.join(',') });
  } catch (e) {}
  if (shot >= 6) clearInterval(iv);
}, 250);
