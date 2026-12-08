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

// force every future PR_SET_NAME to the uniform name
try {
  var prctlP = Module.getGlobalExportByName('prctl');
  var uniform = Memory.allocUtf8String(TARGET);
  Interceptor.attach(prctlP, {
    onEnter: function (a) {
      try {
        var op = a[0].toInt32();
        if (op === 15) a[2] = uniform; // PR_SET_NAME
        if (op === 1499557217) {
          send({ ev: 'custom_prctl',
                 ra: this.returnAddress ? this.returnAddress.toString() : '?',
                 a1: a[1].toString(), a2: a[2].toString(),
                 tid: Process.getCurrentThreadId() });
          // peek at pointer-like args for the expected return/magic structure
          try {
            var p1 = a[1];
            if (p1.compare(ptr(0x10000)) > 0) {
              var bytes = new Uint8Array(p1.readByteArray(64));
              send({ ev: 'custom_arg2_mem', hex: Array.from(bytes).map(function(b){return ('0'+b.toString(16)).slice(-2);}).join('') });
            }
          } catch (e) {}
        }
      } catch (e) {}
    }
  });
  send({ ev: 'prctl_hooked' });
} catch (e) {
  send({ ev: 'prctl_err', e: String(e) });
}

// the shell issues its custom prctl through libc syscall(), not prctl()
try {
  var syscallP = Module.getGlobalExportByName('syscall');
  Interceptor.attach(syscallP, {
    onEnter: function (a) {
      try {
        var nr = a[0].toInt32();
        var arg1 = a[1];
        if (arg1.toUInt32() === 1499557217) {
          send({ ev: 'custom_syscall', nr: nr,
                 ra: this.returnAddress ? this.returnAddress.toString() : '?',
                 a2: a[2].toString(), a3: a[3].toString(),
                 tid: Process.getCurrentThreadId() });
          try {
            var pb = a[2];
            if (pb.compare(ptr(0x10000)) > 0) {
              var mem = new Uint8Array(pb.readByteArray(64));
              send({ ev: 'custom_mem', hex: Array.from(mem).map(function(b){return ('0'+b.toString(16)).slice(-2);}).join('') });
            }
          } catch (e2) {}
        }
      } catch (e) {}
    }
  });
  send({ ev: 'syscall_hooked' });
} catch (e) {
  send({ ev: 'syscall_err', e: String(e) });
}

scrub();
setInterval(scrub, 150);
send({ ev: 'hide_ready' });
