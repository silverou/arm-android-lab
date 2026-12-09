'use strict';
/*
 * Neutralize the two anti-debug flag words found in the decrypted shell:
 *   0x478be0 (u32, OR-accumulated probe bits)
 *   0x478be8 (u8, 1 when Xposed/frida class or string was seen)
 * They are written in the 0x412d64/0x4142d8 collectors and read at
 * 0x412b5c / 0x414470 before the ART hook chain that ends in 0xdead5019.
 * We install an in-process poller that keeps both words at zero, and log
 * every external write attempt for evidence.
 */
var BASE = null;
var flagWord = null;
var flagByte = null;
var hits = 0;

function init() {
  try {
    var m = Process.findModuleByName('l449ca416.so');
    if (m) {
      BASE = m.base;
      // PT_LOAD #3 maps vaddr 0x47c348 at file offset 0x478348: subtract 0x4000.
      flagWord = m.base.add(0x478be0 - 0x4000);
      flagByte = m.base.add(0x478be8 - 0x4000);
      send({ ev: 'flag_base', base: BASE.toString(),
             word: flagWord.toString(), byte: flagByte.toString() });
      return true;
    }
  } catch (e) {}
  return false;
}

function clear() {
  if (!flagWord) return;
  try {
    var w = flagWord.readU32();
    var b = flagByte.readU8();
    if (w || b) {
      hits++;
      if (hits <= 20) send({ ev: 'flag_clear', n: hits, w: w, b: b });
      flagWord.writeU32(0);
      flagByte.writeU8(0);
    }
  } catch (e) {}
}

var ready = false;
setInterval(function () {
  if (!ready) ready = init();
  if (ready) clear();
}, 10);
send({ ev: 'flagzero_ready' });
