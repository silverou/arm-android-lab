'use strict';
/*
 * Dump the runtime .text window around the SIGBUS frame pc 0x12fb54.
 * On disk this address is a harmless strb; the tombstone frame proves the
 * shell rewrites it into the poison jump before dying. Capturing 512 bytes
 * shortly after the module appears lets us compare disk vs runtime bytes.
 */
var DIR = '/data/user/0/com.hongen.app.word/files/';
var fns = {};
['fopen', 'fwrite', 'fclose'].forEach(function (n) {
  var p = null;
  try { p = Module.getGlobalExportByName(n); } catch (e) {}
  if (p) fns[n] = new NativeFunction(p, 'pointer',
    n === 'fwrite' ? ['pointer', 'size_t', 'size_t', 'pointer'] :
    n === 'fclose' ? ['pointer'] : ['pointer', 'pointer']);
});

function writeFile(path, bytes, len) {
  var fp = fns.fopen(Memory.allocUtf8String(path), Memory.allocUtf8String('wb'));
  if (fp.isNull()) return false;
  var buf = Memory.alloc(len);
  buf.writeByteArray(bytes);
  fns.fwrite(buf, 1, len, fp);
  fns.fclose(fp);
  return true;
}

var done = false;
function tryDump() {
  if (done) return;
  try {
    var m = Process.findModuleByName('l449ca416.so');
    if (!m) return;
    var text = m.base.add(0x12fa00);
    var bytes = new Uint8Array(text.readByteArray(0x400));
    var ok = writeFile(DIR + 'textdump_12fa00.bin', bytes, 0x400);
    send({ ev: 'textdump', base: m.base.toString(), ok: ok,
           hex64: Array.from(bytes.slice(0x140,0x180)).map(function(b){return ('0'+b.toString(16)).slice(-2);}).join('') });
    done = true;
  } catch (e) {
    send({ ev: 'textdump_err', e: String(e) });
  }
}

var n = 0;
var poll = setInterval(function () {
  n++;
  tryDump();
  if (done || n > 100) clearInterval(poll);
}, 5);
