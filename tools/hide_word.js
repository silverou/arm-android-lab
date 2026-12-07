'use strict';
/*
 * Uniform thread identity: rename EVERY thread comm to m.ihuman.pinyin so
 * real /proc/self/task/<tid>/status reads present a uniform Name field (the
 * shape that passed the gate on MuMu), and intercept prctl(PR_SET_NAME)
 * so threads created later are named uniformly at birth.
 */
var TARGET = 'com.hongen.app.'; // fallback until re-read from /proc/self/comm below
var TARGET15 = 'm.ihuman.pinyin\u0000';

function setComm(tid, name) {
  var path = Memory.allocUtf8String('/proc/' + Process.id + '/task/' + tid + '/comm');
  var buf = Memory.allocUtf8String(name);
  var fd = openF(path, 1, 0);
  if (fd < 0) return false;
  writeF(fd, buf, name.length);
  closeF(fd);
  return true;
}

var openF = new NativeFunction(Module.getGlobalExportByName('open'), 'int', ['pointer', 'int', 'int']);
var writeF = new NativeFunction(Module.getGlobalExportByName('write'), 'long', ['int', 'pointer', 'long']);
var closeF = new NativeFunction(Module.getGlobalExportByName('close'), 'int', ['int']);
var readF = new NativeFunction(Module.getGlobalExportByName('read'), 'long', ['int', 'pointer', 'long']);

TARGET = (function () {
  try {
    var fd = openF(Memory.allocUtf8String('/proc/self/comm'), 0, 0);
    if (fd < 0) return TARGET;
    var buf = Memory.alloc(64);
    var n = Number(readF(fd, buf, 63));
    closeF(fd);
    if (n <= 0) return TARGET;
    var s = (buf.readUtf8String(n) || '').replace(/\s+$/, '');
    return s.length > 0 ? s : TARGET;
  } catch (e) {
    return TARGET;
  }
})();

function scrub() {
  var renamed = 0;
  var threads;
  try { threads = Process.enumerateThreads(); } catch (e) { return; }
  for (var i = 0; i < threads.length; i++) {
    var t = threads[i];
    if ((t.name || '') !== TARGET) {
      if (setComm(t.id, TARGET)) renamed++;
    }
  }
  if (renamed) send({ ev: 'scrubbed', n: renamed });
}

// force every future PR_SET_NAME to the uniform name
try {
  var prctlP = Module.getGlobalExportByName('prctl');
  var uniform = Memory.allocUtf8String(TARGET);
  Interceptor.attach(prctlP, {
    onEnter: function (a) {
      try {
        if (a[0].toInt32() === 15) a[2] = uniform; // PR_SET_NAME
      } catch (e) {}
    }
  });
  send({ ev: 'prctl_hooked' });
} catch (e) {
  send({ ev: 'prctl_err', e: String(e) });
}

scrub();
setInterval(scrub, 150);
send({ ev: 'hide_ready' });
