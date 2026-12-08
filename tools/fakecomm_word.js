'use strict';
/*
 * Redirect every thread-name read to a genuine /proc/self/comm open.
 * The word shell opens /proc/<pid>/task/<tid>/comm (and /proc/self/comm)
 * via open/openat/openat2; a late-created thread with a foreign name trips
 * the 0xdead5019 thread gate. Instead of serving synthetic memfd content
 * (different fstat size / readlink target, which the shell can detect),
 * we swap the path pointer to /proc/self/comm so the kernel opens a real
 * proc file: content, stat and readlink are all authentic.
 */
var REDIR = Memory.allocUtf8String('/proc/self/comm');
var RE_COMM = /^\/proc\/(self|\d+)\/(task\/(self|\d+)\/)?comm$/;

function isComm(p) {
  try { return p !== null && RE_COMM.test(p.readUtf8String()); } catch (e) { return false; }
}

function hookOpen(name, pathIdx) {
  var addr = null;
  try { addr = Module.getGlobalExportByName(name); } catch (e) {}
  if (addr === null) { send({ ev: 'miss', n: name }); return; }
  Interceptor.attach(addr, {
    onEnter: function (a) {
      try {
        if (isComm(a[pathIdx])) {
          a[pathIdx] = REDIR;
          this.redir = true;
        }
      } catch (e) {}
    },
    onLeave: function (r) {
      if (this.redir) send({ ev: 'comm_redir', n: name, fd: r.toInt32() });
    }
  });
  send({ ev: 'armed', n: name });
}

hookOpen('open', 0);
hookOpen('openat', 1);
hookOpen('openat2', 1);
