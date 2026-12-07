'use strict';
/*
 * Serve uniform fake content for thread-name reads via plain open()/openat().
 * The word shell reads /proc/<pid>/task/<tid>/comm with open() (not openat/fopen,
 * which the bridge covers); a late-created thread with a real name (e.g. gmain)
 * trips the 0xdead5019 thread gate. We back every matching open with an fd to a
 * memfd holding the expected comm value.
 */

var libc = Process.getModuleByName('libc.so');
var memfd_create = new NativeFunction(libc.getExportByName('memfd_create'), 'int', ['pointer', 'uint']);
var writeF = new NativeFunction(libc.getExportByName('write'), 'long', ['int', 'pointer', 'long']);
var lseekF = new NativeFunction(libc.getExportByName('lseek'), 'long', ['int', 'long', 'int']);
var dupF = new NativeFunction(libc.getExportByName('dup'), 'int', ['int']);
var closeF = new NativeFunction(libc.getExportByName('close'), 'int', ['int']);

var FAKE_COMM = 'hongen.app.word\n';
function mkFake(s) {
  var fd = memfd_create(Memory.allocUtf8String('f'), 0);
  if (fd < 0) return -1;
  var b = Memory.allocUtf8String(s);
  writeF(fd, b, s.length);
  lseekF(fd, 0, 0);
  return fd;
}
var fakeCommFd = mkFake(FAKE_COMM);
send({ ev: 'fakecomm', fd: fakeCommFd, val: FAKE_COMM.trim() });

var RE_COMM = /^\/proc\/(self|\d+)\/(task\/(self|\d+)\/)?comm$/;

function isComm(p) {
  try { return p !== null && RE_COMM.test(p.readUtf8String()); } catch (e) { return false; }
}

function serve(onLeave, r) {
  var real = r.toInt32();
  if (real >= 0) closeF(real);
  onLeave.replace(dupF(fakeCommFd));
}

function hookOpen(name, pathIdx) {
  var addr = libc.getExportByName(name);
  Interceptor.attach(addr, {
    onEnter: function (a) { try { this.m = isComm(a[pathIdx]); } catch (e) { this.m = false; } },
    onLeave: function (r) { if (this.m) serve(this, r); }
  });
  send({ ev: 'armed', n: name, fake: fakeCommFd });
}

hookOpen('open', 0);
hookOpen('openat', 1);
