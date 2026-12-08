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

TARGET = 'hongen.app.word'; // last15 of com.hongen.app.word; /proc/self/comm is unreliable under frida spawn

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

// force every future PR_SET_NAME to the uniform name; also force the shell's
// custom prctl probe (op 1499557217) to return 0, it is the last call before
// the 0xdead poison jump on both plain and frida paths.
var CUSTOM_OP = 1499557217;
try {
  var prctlP = Module.getGlobalExportByName('prctl');
  var uniform = Memory.allocUtf8String(TARGET);
  Interceptor.attach(prctlP, {
    onEnter: function (a) {
      try {
        this.opt = a[0].toInt32();
        if (this.opt === 15) a[2] = uniform; // PR_SET_NAME
        if (this.opt === CUSTOM_OP) send({ ev: 'custom_prctl' });
      } catch (e) {}
    },
    onLeave: function (r) {
      try {
        if (this.opt === CUSTOM_OP) r.replace(0);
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
