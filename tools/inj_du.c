/* libdu.so replacement: obtain the JavaVM via JNI_OnLoad, then force-load
 * every class from classlist.txt on a worker thread so the virbox shell
 * restores per-class method bodies in its in-memory dex images. Finally
 * write a done marker. Loaded as a DT_NEEDED of libcocos2dlua.so inside the
 * installed base.apk; libcocos's own "JNI_OnLoad" symbol is renamed so ART's
 * dlsym(handle, "JNI_OnLoad") lands here; we forward to the real one.
 *
 * Built with: clang -O2 -fPIC -shared -nostdlib -Wl,-soname,libdu.so
 *            -fno-stack-protector -o libdu_patch.so inj_du.c
 *            -I$JAVA_HOME/include -I$JAVA_HOME/include/linux
 */
#include <jni.h>
#include <stddef.h>
#include <stdint.h>

extern int open(const char *path, int flags, ...);
extern long read(int fd, void *buf, unsigned long count);
extern long write(int fd, const void *buf, unsigned long count);
extern int close(int fd);
extern int nanosleep(const void *req, void *rem);
extern int __android_log_print(int prio, const char *tag, const char *fmt, ...);
extern int pthread_create(unsigned long *tid, const void *attr,
                          void *(*fn)(void *), void *arg);
extern void *dlopen(const char *name, int flags);
extern void *dlsym(void *handle, const char *name);

#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_APPEND 02000
#define RTLD_NOW 2
#define RTLD_NOLOAD 4

#define LIST "/data/user/0/com.hongen.app.word/files/classlist.txt"
#define MARK "/data/user/0/com.hongen.app.word/files/load_done"
#define LOGF "/data/user/0/com.hongen.app.word/files/load_log.txt"

static JavaVM *g_vm;
static int g_started;

static void logmsg(const char *msg, unsigned v);
static void *worker(void *arg);
static int str_has(const char *hay, const char *needle);
static int str_eq_trim(const char *a, const char *b);
static unsigned long parse_hex(char **p);

typedef jint (*getvms_fn)(JavaVM **, jsize, jsize *);

static getvms_fn find_getvms(void) {
    void *p = dlsym(0, "JNI_GetCreatedJavaVMs");
    if (p) { logmsg("getvms default", 1); return (getvms_fn)p; }
    static const char *paths[] = {
        "/apex/com.android.art/lib64/libnativehelper.so",
        "libnativehelper.so",
        "/apex/com.android.art/lib64/libart.so",
        "libart.so",
        0
    };
    for (int i = 0; paths[i]; i++) {
        void *h = dlopen(paths[i], RTLD_NOW);
        if (!h) { logmsg("dlopen fail", (unsigned)i); continue; }
        p = dlsym(h, "JNI_GetCreatedJavaVMs");
        if (p) { logmsg("getvms handle", (unsigned)i); return (getvms_fn)p; }
        logmsg("dlsym miss", (unsigned)i);
    }
    return 0;
}


extern int mprotect(void *addr, unsigned long len, int prot);
extern void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);

#define DC_SYM "_ZN3art11ClassLinker11DefineClassEPNS_6ThreadEPKcmNS_6HandleINS_6mirror11ClassLoaderEEERKNS_7DexFileERKNS_3dex8ClassDefE"

static unsigned long libart_base(void) {
    int fd = open("/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return 0;
    static char b[1 << 20];
    int n = 0;
    for (;;) {
        long r = read(fd, b + n, (unsigned long)(sizeof(b) - n - 1));
        if (r <= 0) break;
        n += (int)r;
        if (n >= (int)sizeof(b) - 1) break;
    }
    close(fd);
    b[n] = 0;
    char *line = b;
    unsigned long base = 0;
    while (*line) {
        char *nl = line;
        while (*nl && *nl != 10) nl++;
        int last = (*nl == 0);
        *nl = 0;
        if (str_has(line, "/libart.so")) {
            char *sp = line;
            unsigned long a = parse_hex(&sp);
            if (*sp == '-') sp++;
            (void)parse_hex(&sp);
            while (*sp == ' ') sp++;
            char perm = sp[0];
            while (*sp && *sp != ' ') sp++;
            while (*sp == ' ') sp++;
            unsigned long off = parse_hex(&sp);
            (void)perm;
            if (a > off) { base = a - off; break; }
        }
        if (last) break;
        line = nl + 1;
    }
    return base;
}

struct elf64_shdr { unsigned int name, type; unsigned long flags, addr, off, size;
    unsigned int link, info; unsigned long addralign, entsize; };
struct elf64_sym { unsigned int name; unsigned char info, other; unsigned short shndx;
    unsigned long value, size; };

static unsigned long find_dynsym(unsigned long base, const char *want) {
    unsigned char *e = (unsigned char *)base;
    if (e[0] != 0x7f || e[1] != 'E' || e[2] != 'L' || e[3] != 'F') return 0;
    unsigned long phoff = *(unsigned long *)(e + 0x20);
    unsigned short phentsize = *(unsigned short *)(e + 0x36);
    unsigned short phnum = *(unsigned short *)(e + 0x38);
    unsigned char *dyn = 0;
    for (int i = 0; i < phnum; i++) {
        unsigned char *ph = e + phoff + i * phentsize;
        unsigned int type = *(unsigned int *)ph;
        if (type == 2) {
            unsigned long off = *(unsigned long *)(ph + 8);
            unsigned long va = *(unsigned long *)(ph + 16);
            dyn = e + off;
            (void)va;
            break;
        }
    }
    if (!dyn) return 0;
    unsigned long strtab = 0, symtab = 0, hash = 0, strsz = 0;
    for (unsigned char *p = dyn; ; p += 16) {
        unsigned long tag = *(unsigned long *)p;
        unsigned long val = *(unsigned long *)(p + 8);
        if (tag == 0) break;
        if (tag == 5) strtab = val;
        else if (tag == 6) symtab = val;
        else if (tag == 4) hash = val;
        else if (tag == 10) strsz = val;
    }
    if (!strtab || !symtab || !strsz) return 0;
    char *strs = (char *)(base + strtab);
    struct elf64_sym *syms = (struct elf64_sym *)(base + symtab);
    unsigned long count = 0;
    if (hash) {
        unsigned int *h = (unsigned int *)(base + hash);
        count = h[1];
    } else {
        count = 20000;
    }
    int bad = 0;
    for (unsigned long i = 0; i < count && bad < 16; i++) {
        struct elf64_sym *sy = &syms[i];
        if (sy->name == 0 || sy->name >= strsz) { bad++; continue; }
        bad = 0;
        if (str_eq_trim(strs + sy->name, want)) return sy->value;
    }
    return 0;
}

typedef void *(*dc_fn)(void *, void *, const char *, unsigned long, void *, void *, void *);
static dc_fn g_dc_orig;
static void *g_dc_target;
static void *g_dc_tramp;
static unsigned char g_dc_save[16];
static int g_dc_on;
static unsigned long g_dc_seen[256];
static int g_dc_nseen, g_dc_files;
static unsigned long g_dc_hash[1024];
static char jbuf[256];

extern int sigsetjmp(void *env, int savesigs);
extern void siglongjmp(void *env, int val);

static void flush_icache(void *addr, unsigned long len) {
    char *p = (char *)addr;
    for (unsigned long i = 0; i < len; i += 64)
        __asm__ __volatile__("dc cvau, %0" :: "r"(p + i) : "memory");
    __asm__ __volatile__("dsb ish" ::: "memory");
    for (unsigned long i = 0; i < len; i += 64)
        __asm__ __volatile__("ic ivau, %0" :: "r"(p + i) : "memory");
    __asm__ __volatile__("dsb ish; isb" ::: "memory");
}

static void *dc_hook(void *, void *, const char *, unsigned long, void *, void *, void *);

static void dc_install(void) {
    if (!g_dc_target) return;
    g_dc_tramp = mmap(0, 4096, 7, 0x22, -1, 0); /* RWX anonymous */
    if (!g_dc_tramp || g_dc_tramp == (void *)-1) {
        logmsg("dc mmap fail", 0);
        g_dc_tramp = 0;
        return;
    }
    unsigned char *t = (unsigned char *)g_dc_tramp;
    __builtin_memcpy(t, g_dc_save, 16);
    unsigned int i1 = 0x58000050u; /* ldr x16, #8 */
    unsigned int i2 = 0xD61F0200u; /* br x16 */
    unsigned long back = (unsigned long)g_dc_target + 16;
    __builtin_memcpy(t + 16, &i1, 4);
    __builtin_memcpy(t + 20, &i2, 4);
    __builtin_memcpy(t + 24, &back, 8);
    flush_icache(g_dc_tramp, 32);

    unsigned int j1 = 0x58000050u;
    unsigned int j2 = 0xD61F0200u;
    unsigned long fwd = (unsigned long)dc_hook;
    unsigned char sc[16];
    __builtin_memcpy(sc, &j1, 4);
    __builtin_memcpy(sc + 4, &j2, 4);
    __builtin_memcpy(sc + 8, &fwd, 8);
    __builtin_memcpy(g_dc_target, sc, 16);
    flush_icache(g_dc_target, 16);
    g_dc_on = 1;
    logmsg("dc tramp", 1);
}

struct iov64 { void *base; unsigned long len; };
extern long process_vm_readv(int pid, const struct iov64 *local, unsigned long liovcnt,
                             const struct iov64 *remote, unsigned long riovcnt,
                             unsigned long flags);
extern int getpid(void);

static long vm_read_self(void *dst, const void *src, unsigned long len) {
    struct iov64 l = {dst, len};
    struct iov64 r = {(void *)src, len};
    return process_vm_readv(getpid(), &l, 1, &r, 1, 0);
}

static void dc_capture(void *dexfile, const char *desc) {
    if (!dexfile || g_dc_nseen >= 250) return;
    for (int i = 0; i < g_dc_nseen; i++) if (g_dc_seen[i] == (unsigned long)dexfile) return;
    g_dc_seen[g_dc_nseen++] = (unsigned long)dexfile;
    unsigned long q1 = 0;
    if (vm_read_self(&q1, (char *)dexfile + 8, 8) != 8) {
        __android_log_print(4, "injdu", "DC vmfail obj");
        return;
    }
    unsigned long beg = q1 & 0x0000ffffffffffffUL;
    unsigned char hdr[112];
    if (vm_read_self(hdr, (void *)beg, 112) != 112) {
        __android_log_print(4, "injdu", "DC vmfail hdr beg=%lx", beg);
        return;
    }
    if (hdr[0] != 'd' || hdr[1] != 'e' || hdr[2] != 'x' || hdr[3] != 10) {
        __android_log_print(4, "injdu", "DC nomagic beg=%lx", beg);
        logmsg("DC nomagic", (unsigned)beg);
        return;
    }
    unsigned long fsz = (unsigned long)hdr[32] | ((unsigned long)hdr[33] << 8) |
                        ((unsigned long)hdr[34] << 16) | ((unsigned long)hdr[35] << 24);
    if (fsz < 112 || fsz > 64UL * 1024 * 1024) {
        __android_log_print(4, "injdu", "DC badsize %lx", fsz);
        return;
    }
    char fn[96]; char *out = fn;
    const char *dir = "/data/user/0/com.hongen.app.word/files/";
    while (*dir) *out++ = *dir++;
    *out++ = 'd'; *out++ = 'f'; *out++ = '_';
    unsigned t = (unsigned)g_dc_files; char tb[16]; int tn = 0;
    if (!t) tb[tn++] = '0';
    while (t) { tb[tn++] = (char)('0' + t % 10); t /= 10; }
    while (tn) *out++ = tb[--tn];
    *out++ = '.'; *out++ = 'd'; *out++ = 'e'; *out++ = 'x';
    *out = 0;
    int fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    unsigned long off = 0;
    char buf[65536];
    if (fd >= 0) {
        while (off < fsz) {
            unsigned long chunk = fsz - off;
            if (chunk > sizeof(buf)) chunk = sizeof(buf);
            long got = vm_read_self(buf, (char *)beg + off, chunk);
            if (got <= 0) break;
            long wr = write(fd, buf, (unsigned long)got);
            if (wr <= 0) break;
            off += (unsigned long)wr;
        }
        close(fd);
        if (off == fsz) g_dc_files++;
    }
    __android_log_print(4, "injdu", "DC save %s size=%lx got=%lx desc=%s",
                        fn, fsz, off, desc ? desc : "?");
    logmsg("DC save bytes", (unsigned)(off / 1024));
}

static void *dc_hook(void *cl, void *self, const char *desc, unsigned long flags,
                     void *loader, void *dexfile, void *classdef) {
    dc_capture(dexfile, desc);
    if (g_dc_tramp) {
        dc_fn f = (dc_fn)g_dc_tramp;
        return f(cl, self, desc, flags, loader, dexfile, classdef);
    }
    return g_dc_orig(cl, self, desc, flags, loader, dexfile, classdef);
}

static void install_dc_hook(void) {
    unsigned long base = libart_base();
    logmsg("libart base?", base ? 1 : 0);
    if (!base) return;
    unsigned long off = find_dynsym(base, DC_SYM);
    logmsg("dc sym off", (unsigned)off);
    if (!off) return;
    g_dc_target = (void *)(base + off);
    g_dc_orig = (dc_fn)g_dc_target;
    __builtin_memcpy(g_dc_save, g_dc_target, 16);
    unsigned long page = (unsigned long)g_dc_target & ~0xfffUL;
    if (mprotect((void *)page, 0x2000, 7) != 0) {
        logmsg("dc mprotect fail", 0);
        return;
    }
    dc_install();
    logmsg("dc hook on", g_dc_on);
}

static void probe_libart(void) {
    void *h = dlopen("/apex/com.android.art/lib64/libart.so", RTLD_NOW);
    logmsg("libart handle", h ? 1u : 0u);
    if (!h) return;
    static const char *names[] = {
        "_ZN3art11ClassLinker11DefineClassEPNS_6ThreadERKNS_6DexFileENS_6HandleINS_6mirror11ClassLoaderEEERKNS_6DexFile8ClassDefE",
        "_ZN3art11ClassLinker11DefineClassEPNS_6ThreadEPKNS_6DexFileENS_6HandleINS_6mirror11ClassLoaderEEERKNS_6DexFile8ClassDefEPKc",
        "_ZN3art11ClassLinker9FindClassEPNS_6ThreadEPKcNS_6HandleINS_6mirror11ClassLoaderEEE",
        "_ZN3art9JavaVMExt12AddGlobalRefEPNS_6ThreadENS_6ObjPtrINS_6mirror6ObjectEEE",
    };
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        void *p = dlsym(h, names[i]);
        logmsg(p ? "sym hit" : "sym miss", i);
    }
}

static void start_worker(void) {
    unsigned long tid;
    if (g_started) return;
    g_started = 1;
    pthread_create(&tid, 0, worker, 0);
}

static void num_append(char **p, unsigned v) {
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v) { tmp[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) *(*p)++ = tmp[--n];
}

static void logmsg(const char *msg, unsigned v) {
    char buf[160];
    char *p = buf;
    while (*msg) *p++ = *msg++;
    num_append(&p, v);
    *p = 0;
    __android_log_print(4, "injdu", "%s", buf);
    int fd = open(LOGF, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        buf[p - buf] = '\n';
        write(fd, buf, (unsigned long)(p - buf + 1));
        close(fd);
    }
}

static void sleep_s(unsigned s) {
    struct { long sec; long nsec; } ts;
    ts.sec = (long)s; ts.nsec = 0;
    nanosleep(&ts, 0);
}

static int read_all(const char *path, char *buf, int cap) {
    int fd = open(path, O_RDONLY, 0);
    if (fd < 0) return -1;
    int total = 0;
    for (;;) {
        long n = read(fd, buf + total, (unsigned long)(cap - total - 1));
        if (n <= 0) break;
        total += (int)n;
        if (total >= cap - 1) break;
    }
    close(fd);
    buf[total] = 0;
    return total;
}

static void write_mark(unsigned ok, unsigned err) {
    char buf[64];
    char *p = buf;
    *p++ = 'o'; *p++ = 'k'; *p++ = '=';
    num_append(&p, ok);
    *p++ = ' ';
    *p++ = 'e'; *p++ = 'r'; *p++ = 'r'; *p++ = '=';
    num_append(&p, err);
    *p++ = '\n';
    int fd = open(MARK, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { write(fd, buf, (unsigned long)(p - buf)); close(fd); }
}

static jobject get_app(JNIEnv *env) {
    for (int i = 0; i < 300; i++) {
        jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
        if (!at) { (*env)->ExceptionClear(env); sleep_s(1); continue; }
        jmethodID mid = (*env)->GetStaticMethodID(
            env, at, "currentApplication", "()Landroid/app/Application;");
        if (!mid) { (*env)->ExceptionClear(env); sleep_s(1); continue; }
        jobject app = (*env)->CallStaticObjectMethod(env, at, mid);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); app = 0; }
        (*env)->DeleteLocalRef(env, at);
        if (app) return app;
        sleep_s(1);
    }
    return 0;
}

static jobject get_loadedapk_loader(JNIEnv *env) {
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { (*env)->ExceptionClear(env); return 0; }
    jmethodID cur = (*env)->GetStaticMethodID(
        env, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject th = (*env)->CallStaticObjectMethod(env, at, cur);
    if ((*env)->ExceptionCheck(env) || !th) { (*env)->ExceptionClear(env); return 0; }
    jfieldID f = (*env)->GetFieldID(env, at, "mBoundApplication",
                                    "Landroid/app/ActivityThread$AppBindData;");
    jobject bind = f ? (*env)->GetObjectField(env, th, f) : 0;
    if ((*env)->ExceptionCheck(env) || !bind) { (*env)->ExceptionClear(env); return 0; }
    jclass bc = (*env)->FindClass(env, "android/app/ActivityThread$AppBindData");
    jfieldID fi = (*env)->GetFieldID(env, bc, "info", "Landroid/app/LoadedApk;");
    jobject info = fi ? (*env)->GetObjectField(env, bind, fi) : 0;
    if ((*env)->ExceptionCheck(env) || !info) { (*env)->ExceptionClear(env); return 0; }
    jclass lc = (*env)->FindClass(env, "android/app/LoadedApk");
    jfieldID fl = (*env)->GetFieldID(env, lc, "mClassLoader",
                                     "Ljava/lang/ClassLoader;");
    jobject loader = fl ? (*env)->GetObjectField(env, info, fl) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return 0; }
    return loader;
}

static void log_obj(JNIEnv *env, jobject o, const char *tag) {
    if (!o) { logmsg(tag, 0); return; }
    jclass c = (*env)->GetObjectClass(env, o);
    jclass clsClass = (*env)->FindClass(env, "java/lang/Class");
    if (!c || !clsClass) {
        (*env)->ExceptionClear(env);
        logmsg(tag, 1);
        return;
    }
    jmethodID n = (*env)->GetMethodID(env, clsClass, "getName",
                                      "()Ljava/lang/String;");
    if (!n) { (*env)->ExceptionClear(env); logmsg(tag, 2); return; }
    jstring s = (*env)->CallObjectMethod(env, c, n);
    const char *u = 0;
    if (s && !(*env)->ExceptionCheck(env)) u = (*env)->GetStringUTFChars(env, s, 0);
    if (u) {
        __android_log_print(4, "injdu", "%s %s", tag, u);
        (*env)->ReleaseStringUTFChars(env, s, u);
    }
    if (s) (*env)->DeleteLocalRef(env, s);
    (*env)->DeleteLocalRef(env, clsClass);
    (*env)->DeleteLocalRef(env, c);
}

static jobject try_loader(JNIEnv *env, jobject loader, jmethodID lc) {
    jstring js = (*env)->NewStringUTF(env, "org.cocos2dx.lua.AppActivity");
    if (!js) { (*env)->ExceptionClear(env); return 0; }
    jobject c = (*env)->CallObjectMethod(env, loader, lc, js);
    (*env)->DeleteLocalRef(env, js);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return 0; }
    (*env)->DeleteLocalRef(env, c);
    return loader;
}

/* scan static/instance fields of the shell Application class for a
 * ClassLoader that can actually resolve a business class */
static jobject find_loader_by_field(JNIEnv *env, jobject app, jclass clCL,
                                    jmethodID lc) {
    jclass cls = (*env)->GetObjectClass(env, app);
    jclass clsClass = (*env)->FindClass(env, "java/lang/Class");
    jmethodID gdf = (*env)->GetMethodID(env, clsClass, "getDeclaredFields",
                                        "()[Ljava/lang/reflect/Field;");
    jobjectArray arr = gdf ? (*env)->CallObjectMethod(env, cls, gdf) : 0;
    if ((*env)->ExceptionCheck(env) || !arr) {
        (*env)->ExceptionClear(env); logmsg("no fields", 0); return 0;
    }
    jsize n = (*env)->GetArrayLength(env, arr);
    logmsg("fields", (unsigned)n);
    jclass fcls = (*env)->FindClass(env, "java/lang/reflect/Field");
    jmethodID setAcc = (*env)->GetMethodID(env, fcls, "setAccessible", "(Z)V");
    jmethodID fget = (*env)->GetMethodID(env, fcls, "get",
                                         "(Ljava/lang/Object;)Ljava/lang/Object;");
    jobject found = 0;
    for (jsize i = 0; i < n && !found; i++) {
        jobject fld = (*env)->GetObjectArrayElement(env, arr, i);
        if (!fld) continue;
        (*env)->CallVoidMethod(env, fld, setAcc, 1);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); }
        jobject v = (*env)->CallObjectMethod(env, fld, fget, app);
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); v = 0; }
        if (v && (*env)->IsInstanceOf(env, v, clCL)) {
            log_obj(env, v, "fieldloader");
            found = try_loader(env, v, lc);
            if (!found) logmsg("fieldloader noload", (unsigned)i);
        }
        if (v) (*env)->DeleteLocalRef(env, v);
        (*env)->DeleteLocalRef(env, fld);
    }
    (*env)->DeleteLocalRef(env, arr);
    (*env)->DeleteLocalRef(env, fcls);
    (*env)->DeleteLocalRef(env, clsClass);
    (*env)->DeleteLocalRef(env, cls);
    return found;
}

static int str_has(const char *hay, const char *needle) {
    if (!hay || !needle) return 0;
    for (; *hay; hay++) {
        const char *h = hay, *n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return 1;
    }
    return 0;
}

static void dispatch_tap(JNIEnv *env, jobject view, float x, float y) {
    if (!view) return;
    jclass me = (*env)->FindClass(env, "android/view/MotionEvent");
    jclass sc = (*env)->FindClass(env, "android/os/SystemClock");
    jclass vc = (*env)->GetObjectClass(env, view);
    if (!me || !sc || !vc) { (*env)->ExceptionClear(env); return; }
    jmethodID um = (*env)->GetStaticMethodID(env, sc, "uptimeMillis", "()J");
    jmethodID ob = (*env)->GetStaticMethodID(
        env, me, "obtain", "(JJIFFI)Landroid/view/MotionEvent;");
    jmethodID dt = (*env)->GetMethodID(env, vc, "dispatchTouchEvent",
                                       "(Landroid/view/MotionEvent;)Z");
    if (!um || !ob || !dt) {
        (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, vc);
        (*env)->DeleteLocalRef(env, me);
        (*env)->DeleteLocalRef(env, sc);
        return;
    }
    jlong t = (*env)->CallStaticLongMethod(env, sc, um);
    for (int act = 0; act <= 1; act++) {
        jobject ev = (*env)->CallStaticObjectMethod(env, me, ob, t, t +
                                                    (jlong)act * 40, act, x, y, 0);
        if (ev && !(*env)->ExceptionCheck(env)) {
            (*env)->CallBooleanMethod(env, view, dt, ev);
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            jmethodID rc = (*env)->GetMethodID(env, me, "recycle", "()V");
            if (rc) (*env)->CallVoidMethod(env, ev, rc);
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        } else if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        if (ev) (*env)->DeleteLocalRef(env, ev);
    }
    (*env)->DeleteLocalRef(env, vc);
    (*env)->DeleteLocalRef(env, me);
    (*env)->DeleteLocalRef(env, sc);
}

static int str_eq_trim(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a == ' ' || *a == '\n' || *a == '\t') a++;
    size_t lb = 0;
    while (b[lb]) lb++;
    size_t la = 0;
    while (a[la]) la++;
    while (la && (a[la - 1] == ' ' || a[la - 1] == '\n' ||
                  a[la - 1] == '\t')) la--;
    if (la != lb) return 0;
    for (size_t i = 0; i < la; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int click_text_rec(JNIEnv *env, jobject view, const char *word,
                          int depth, int *budget) {
    if (!view || depth > 40 || --(*budget) <= 0) return 0;
    jclass tv = (*env)->FindClass(env, "android/widget/TextView");
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    jclass obj = (*env)->FindClass(env, "java/lang/Object");
    int hit = 0;
    if (tv && (*env)->IsInstanceOf(env, view, tv)) {
        jmethodID gt = (*env)->GetMethodID(env, tv, "getText",
                                           "()Ljava/lang/CharSequence;");
        jobject cs = gt ? (*env)->CallObjectMethod(env, view, gt) : 0;
        if (cs && !(*env)->ExceptionCheck(env)) {
            jmethodID ts = (*env)->GetMethodID(env, obj, "toString",
                                               "()Ljava/lang/String;");
            jstring s = ts ? (*env)->CallObjectMethod(env, cs, ts) : 0;
            if (s && !(*env)->ExceptionCheck(env)) {
                const char *u = (*env)->GetStringUTFChars(env, s, 0);
                if (u) {
                    if (str_eq_trim(u, word) && !str_has(u, "不同意") &&
                        !str_has(u, "取消")) {
                        jclass vc = (*env)->FindClass(env, "android/view/View");
                        jmethodID pc = (*env)->GetMethodID(env, vc,
                                                           "performClick", "()Z");
                        jmethodID pp = (*env)->GetMethodID(
                            env, vc, "getParent", "()Landroid/view/ViewParent;");
                        jobject chain[4] = {0, 0, 0, 0};
                        chain[0] = view;
                        int clen = 1;
                        while (clen < 4) {
                            jobject par = pp ? (*env)->CallObjectMethod(
                                env, chain[clen - 1], pp) : 0;
                            if ((*env)->ExceptionCheck(env)) {
                                (*env)->ExceptionClear(env); par = 0;
                            }
                            if (!par) break;
                            if (!(*env)->IsInstanceOf(env, par, vc)) {
                                (*env)->DeleteLocalRef(env, par);
                                break;
                            }
                            chain[clen++] = par;
                        }
                        for (int lvl = 0; lvl < clen; lvl++) {
                            jboolean r = pc ? (*env)->CallBooleanMethod(
                                env, chain[lvl], pc) : 0;
                            if ((*env)->ExceptionCheck(env)) {
                                (*env)->ExceptionClear(env); r = 0;
                            }
                            jclass cc = (*env)->GetObjectClass(env, chain[lvl]);
                            jclass clsClass = (*env)->FindClass(env, "java/lang/Class");
                            jmethodID nm = clsClass ? (*env)->GetMethodID(
                                env, clsClass, "getName", "()Ljava/lang/String;") : 0;
                            jstring ns = nm ? (*env)->CallObjectMethod(env, cc, nm) : 0;
                            const char *cnu = ns
                                ? (*env)->GetStringUTFChars(env, ns, 0) : 0;
                            __android_log_print(4, "injdu", "click lvl%d r=%d %s",
                                                lvl, (int)r, cnu ? cnu : "?");
                            if (cnu) (*env)->ReleaseStringUTFChars(env, ns, cnu);
                            if (ns) (*env)->DeleteLocalRef(env, ns);
                            if (clsClass) (*env)->DeleteLocalRef(env, clsClass);
                            if (cc) (*env)->DeleteLocalRef(env, cc);
                            if (r) { hit = 1; break; }
                        }
                        if (!hit) {
                            for (int lvl = 0; lvl < clen && !hit; lvl++) {
                                jclass vv = (*env)->GetObjectClass(env, chain[lvl]);
                                jmethodID gw = vv ? (*env)->GetMethodID(
                                    env, vv, "getWidth", "()I") : 0;
                                jmethodID gh = vv ? (*env)->GetMethodID(
                                    env, vv, "getHeight", "()I") : 0;
                                jint w = gw ? (*env)->CallIntMethod(env, chain[lvl], gw) : 0;
                                jint h = gh ? (*env)->CallIntMethod(env, chain[lvl], gh) : 0;
                                if ((*env)->ExceptionCheck(env)) {
                                    (*env)->ExceptionClear(env); w = h = 0;
                                }
                                __android_log_print(4, "injdu",
                                    "touch lvl%d %dx%d", lvl, (int)w, (int)h);
                                if (w > 0 && h > 0)
                                    dispatch_tap(env, chain[lvl], w / 2.0f, h / 2.0f);
                                if (vv) (*env)->DeleteLocalRef(env, vv);
                            }
                            hit = 1;
                        }
                        for (int lvl = 1; lvl < clen; lvl++) {
                            (*env)->DeleteLocalRef(env, chain[lvl]);
                        }
                    }
                    (*env)->ReleaseStringUTFChars(env, s, u);
                }
            }
            if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
            if (s) (*env)->DeleteLocalRef(env, s);
        } else if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        if (cs) (*env)->DeleteLocalRef(env, cs);
    } else if (vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt",
                                           "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                int r = click_text_rec(env, ch, word, depth + 1, budget);
                if (r) hit = 1;
                if (ch) (*env)->DeleteLocalRef(env, ch);
                if (*budget <= 0) break;
            }
        }
    }
    if (tv) (*env)->DeleteLocalRef(env, tv);
    if (vg) (*env)->DeleteLocalRef(env, vg);
    if (obj) (*env)->DeleteLocalRef(env, obj);
    return hit;
}

static int try_accept_privacy(JNIEnv *env) {
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { (*env)->ExceptionClear(env); return -1; }
    jmethodID cur = (*env)->GetStaticMethodID(
        env, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject th = cur ? (*env)->CallStaticObjectMethod(env, at, cur) : 0;
    jfieldID fm = (*env)->GetFieldID(env, at, "mActivities",
                                     "Landroid/util/ArrayMap;");
    jobject map = fm ? (*env)->GetObjectField(env, th, fm) : 0;
    if ((*env)->ExceptionCheck(env) || !map) {
        (*env)->ExceptionClear(env); logmsg("no activities", 0); return -2;
    }
    jclass am = (*env)->FindClass(env, "android/util/ArrayMap");
    jmethodID sz = (*env)->GetMethodID(env, am, "size", "()I");
    jmethodID va = (*env)->GetMethodID(env, am, "valueAt",
                                       "(I)Ljava/lang/Object;");
    jclass rc = (*env)->FindClass(env, "android/app/ActivityThread$ActivityClientRecord");
    jfieldID fa = (*env)->GetFieldID(env, rc, "activity", "Landroid/app/Activity;");
    jclass ac = (*env)->FindClass(env, "android/app/Activity");
    jmethodID gw = (*env)->GetMethodID(env, ac, "getWindow",
                                       "()Landroid/view/Window;");
    jmethodID mfin = (*env)->GetMethodID(env, ac, "isFinishing", "()Z");
    jclass wc = (*env)->FindClass(env, "android/view/Window");
    jmethodID gd = (*env)->GetMethodID(env, wc, "getDecorView",
                                       "()Landroid/view/View;");
    jint n = sz ? (*env)->CallIntMethod(env, map, sz) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
    int clicked = 0;
    for (jint i = 0; i < n && !clicked; i++) {
        jobject per = va ? (*env)->CallObjectMethod(env, map, va, i) : 0;
        if ((*env)->ExceptionCheck(env) || !per) { (*env)->ExceptionClear(env); continue; }
        jobject act = fa ? (*env)->GetObjectField(env, per, fa) : 0;
        if (act) {
            int is_priv = 0;
            {
                jclass ac2 = (*env)->GetObjectClass(env, act);
                jclass ccls = (*env)->FindClass(env, "java/lang/Class");
                jmethodID nm = ccls ? (*env)->GetMethodID(
                    env, ccls, "getName", "()Ljava/lang/String;") : 0;
                jstring ns = nm ? (*env)->CallObjectMethod(env, ac2, nm) : 0;
                const char *cnu = ns ? (*env)->GetStringUTFChars(env, ns, 0) : 0;
                if (cnu) {
                    is_priv = str_has(cnu, "Privacy");
                    (*env)->ReleaseStringUTFChars(env, ns, cnu);
                }
                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                if (ns) (*env)->DeleteLocalRef(env, ns);
                if (ccls) (*env)->DeleteLocalRef(env, ccls);
                if (ac2) (*env)->DeleteLocalRef(env, ac2);
            }
            jboolean finishing = mfin ? (*env)->CallBooleanMethod(env, act, mfin) : 0;
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionClear(env); finishing = 1;
            }
            if (is_priv && !finishing) {
                jobject win = gw ? (*env)->CallObjectMethod(env, act, gw) : 0;
                jobject dec = (win && gd) ? (*env)->CallObjectMethod(env, win, gd) : 0;
                if (dec) {
                    int budget = 2000;
                    static const char *words[] = {"同意", "确定", "继续", "我知道了"};
                    clicked = 0;
                    for (int wi = 0; wi < 4 && !clicked; wi++) {
                        clicked = click_text_rec(env, dec, words[wi], 0, &budget);
                    }
                    (*env)->DeleteLocalRef(env, dec);
                }
                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                if (win) (*env)->DeleteLocalRef(env, win);
            }
            (*env)->DeleteLocalRef(env, act);
        }
        if (per) (*env)->DeleteLocalRef(env, per);
    }
    (*env)->DeleteLocalRef(env, map);
    (*env)->DeleteLocalRef(env, at);
    return clicked;
}

static jobject probe_load(JNIEnv *env, jobject loader, jmethodID lc,
                          const char *name) {
    jstring js = (*env)->NewStringUTF(env, name);
    if (!js) { (*env)->ExceptionClear(env); return 0; }
    jobject c = (*env)->CallObjectMethod(env, loader, lc, js);
    (*env)->DeleteLocalRef(env, js);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return 0; }
    return c;
}

static jobject main_tccl(JNIEnv *env) {
    jclass lo = (*env)->FindClass(env, "android/os/Looper");
    jmethodID gm = lo ? (*env)->GetStaticMethodID(
        env, lo, "getMainLooper", "()Landroid/os/Looper;") : 0;
    jobject loo = gm ? (*env)->CallStaticObjectMethod(env, lo, gm) : 0;
    jobject thr = 0;
    if (loo) {
        jclass loc = (*env)->GetObjectClass(env, loo);
        jmethodID gt = (*env)->GetMethodID(env, loc, "getThread",
                                           "()Ljava/lang/Thread;");
        thr = gt ? (*env)->CallObjectMethod(env, loo, gt) : 0;
        (*env)->DeleteLocalRef(env, loc);
    }
    jobject ldr = 0;
    if (thr) {
        jclass tc = (*env)->FindClass(env, "java/lang/Thread");
        jmethodID gc = (*env)->GetMethodID(env, tc, "getContextClassLoader",
                                           "()Ljava/lang/ClassLoader;");
        ldr = gc ? (*env)->CallObjectMethod(env, thr, gc) : 0;
        (*env)->DeleteLocalRef(env, tc);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        ldr = 0;
    }
    if (loo) (*env)->DeleteLocalRef(env, loo);
    if (thr) (*env)->DeleteLocalRef(env, thr);
    if (lo) (*env)->DeleteLocalRef(env, lo);
    return ldr;
}

static jobject act_loader(JNIEnv *env) {
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { (*env)->ExceptionClear(env); return 0; }
    jmethodID cur = (*env)->GetStaticMethodID(
        env, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject th = cur ? (*env)->CallStaticObjectMethod(env, at, cur) : 0;
    jfieldID fm = (*env)->GetFieldID(env, at, "mActivities",
                                     "Landroid/util/ArrayMap;");
    jobject map = fm ? (*env)->GetObjectField(env, th, fm) : 0;
    jobject ldr = 0;
    if (map) {
        jclass am = (*env)->FindClass(env, "android/util/ArrayMap");
        jmethodID sz = (*env)->GetMethodID(env, am, "size", "()I");
        jmethodID va = (*env)->GetMethodID(env, am, "valueAt",
                                           "(I)Ljava/lang/Object;");
        jclass rc = (*env)->FindClass(
            env, "android/app/ActivityThread$ActivityClientRecord");
        jfieldID fa = (*env)->GetFieldID(env, rc, "activity",
                                         "Landroid/app/Activity;");
        jclass ccls = (*env)->FindClass(env, "java/lang/Class");
        jmethodID gc = (*env)->GetMethodID(env, ccls, "getClassLoader",
                                           "()Ljava/lang/ClassLoader;");
        jint n = sz ? (*env)->CallIntMethod(env, map, sz) : 0;
        for (jint i = 0; i < n && !ldr; i++) {
            jobject per = va ? (*env)->CallObjectMethod(env, map, va, i) : 0;
            jobject act = (per && fa) ? (*env)->GetObjectField(env, per, fa) : 0;
            if (act) {
                jclass ac2 = (*env)->GetObjectClass(env, act);
                if (ac2 && gc) {
                    ldr = (*env)->CallObjectMethod(env, ac2, gc);
                }
                if (ac2) (*env)->DeleteLocalRef(env, ac2);
                (*env)->DeleteLocalRef(env, act);
            }
            if (per) (*env)->DeleteLocalRef(env, per);
        }
        if (ccls) (*env)->DeleteLocalRef(env, ccls);
        if (rc) (*env)->DeleteLocalRef(env, rc);
        if (am) (*env)->DeleteLocalRef(env, am);
        (*env)->DeleteLocalRef(env, map);
    }
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ldr = 0; }
    if (th) (*env)->DeleteLocalRef(env, th);
    (*env)->DeleteLocalRef(env, at);
    return ldr;
}

static void dexfile_probe(JNIEnv *env, jobject loader) {
    jmethodID lc = (*env)->GetMethodID(env,
        (*env)->FindClass(env, "java/lang/ClassLoader"), "loadClass",
        "(Ljava/lang/String;)Ljava/lang/Class;");
    jclass bdcl = (*env)->FindClass(env, "dalvik/system/BaseDexClassLoader");
    jfieldID fpl = bdcl ? (*env)->GetFieldID(env, bdcl, "pathList",
                                             "Ldalvik/system/DexPathList;") : 0;
    jobject pl = fpl ? (*env)->GetObjectField(env, loader, fpl) : 0;
    if (!pl) { (*env)->ExceptionClear(env); logmsg("dexprobe nopath", 0); return; }
    jclass plc = (*env)->FindClass(env, "dalvik/system/DexPathList");
    jfieldID fel = (*env)->GetFieldID(env, plc, "dexElements",
                                      "[Ldalvik/system/DexPathList$Element;");
    jobjectArray els = fel ? (*env)->GetObjectField(env, pl, fel) : 0;
    if (!els) { (*env)->ExceptionClear(env); logmsg("dexprobe noels", 0); return; }
    jsize n = (*env)->GetArrayLength(env, els);
    logmsg("dexprobe els", (unsigned)n);
    jclass ec = (*env)->FindClass(env, "dalvik/system/DexPathList$Element");
    jfieldID fdf = (*env)->GetFieldID(env, ec, "dexFile", "Ldalvik/system/DexFile;");
    jclass dfc = (*env)->FindClass(env, "dalvik/system/DexFile");
    jfieldID fck = (*env)->GetFieldID(env, dfc, "mCookie", "Ljava/lang/Object;");
    jmethodID gcn = (*env)->GetStaticMethodID(
        env, dfc, "getClassNameList",
        "(Ljava/lang/Object;)[Ljava/lang/String;");
    for (jsize i = 0; i < n && i < 16; i++) {
        jobject el = (*env)->GetObjectArrayElement(env, els, i);
        jobject df = (el && fdf) ? (*env)->GetObjectField(env, el, fdf) : 0;
        jobject ck = (df && fck) ? (*env)->GetObjectField(env, df, fck) : 0;
        if (df) {
            jobject cn = gcn ? (*env)->CallStaticObjectMethod(env, dfc, gcn, ck) : 0;
            if (cn && !(*env)->ExceptionCheck(env)) {
                jsize m = (*env)->GetArrayLength(env, cn);
                logmsg("dexfile classes", (unsigned)m);
                if (m > 0) {
                    for (jsize k = 0; k < 3; k++) {
                        jstring s = (jstring)(*env)->GetObjectArrayElement(env, cn, k);
                        const char *u = s ? (*env)->GetStringUTFChars(env, s, 0) : 0;
                        __android_log_print(4, "injdu", "DFC %s", u ? u : "?");
                        if (u) (*env)->ReleaseStringUTFChars(env, s, u);
                        if (s) (*env)->DeleteLocalRef(env, s);
                    }
                }
                (*env)->DeleteLocalRef(env, cn);
            } else {
                (*env)->ExceptionClear(env);
                logmsg("dexfile nolist", (unsigned)i);
            }
        }
        if (ck) (*env)->DeleteLocalRef(env, ck);
        if (df) (*env)->DeleteLocalRef(env, df);
        if (el) (*env)->DeleteLocalRef(env, el);
    }
    (*env)->DeleteLocalRef(env, dfc);
    (*env)->DeleteLocalRef(env, ec);
    (*env)->DeleteLocalRef(env, els);
    (*env)->DeleteLocalRef(env, plc);
    (*env)->DeleteLocalRef(env, pl);
    (*env)->DeleteLocalRef(env, bdcl);
}

static int run_force(JNIEnv *env, jobject parent, jmethodID lc, int nclasses) {
    jclass dcl = (*env)->FindClass(env, "dalvik/system/DexClassLoader");
    jmethodID ctor = dcl ? (*env)->GetMethodID(
        env, dcl, "<init>",
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
        "Ljava/lang/ClassLoader;)V") : 0;
    jstring p = (*env)->NewStringUTF(
        env, "/data/user/0/com.hongen.app.word/files/force.dex");
    jstring o = (*env)->NewStringUTF(
        env, "/data/user/0/com.hongen.app.word/files/dexopt");
    if (!dcl || !ctor || !p || !o) {
        (*env)->ExceptionClear(env);
        logmsg("force setup fail", 0);
        return -1;
    }
    jobject dl = (*env)->NewObject(env, dcl, ctor, p, o, (jobject)0, parent);
    if ((*env)->ExceptionCheck(env) || !dl) {
        (*env)->ExceptionClear(env);
        logmsg("force dcl fail", 0);
        return -2;
    }
    jstring cn = (*env)->NewStringUTF(env, "force.Force");
    jobject fc = cn ? (*env)->CallObjectMethod(env, dl, lc, cn) : 0;
    if ((*env)->ExceptionCheck(env) || !fc) {
        (*env)->ExceptionClear(env);
        logmsg("force class fail", 0);
        return -3;
    }
    int ok = 0, fail = 0;
    char nm[8] = {'f', 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < nclasses; i++) {
        int t = i;
        for (int k = 5; k >= 1; k--) { nm[k] = (char)('0' + t % 10); t /= 10; }
        jmethodID m = (*env)->GetStaticMethodID(env, (jclass)fc, nm, "()V");
        if (!m) {
            (*env)->ExceptionClear(env);
            fail++;
            if (fail <= 10) {
                __android_log_print(4, "injdu", "FORCE_NOMID %s", nm);
            }
            continue;
        }
        (*env)->CallStaticVoidMethod(env, (jclass)fc, m);
        if ((*env)->ExceptionCheck(env)) {
            if (fail < 5) {
                __android_log_print(4, "injdu", "FORCE_ERR %s", nm);
                (*env)->ExceptionDescribe(env);
            }
            (*env)->ExceptionClear(env);
            fail++;
        } else {
            ok++;
            if (ok <= 5) __android_log_print(4, "injdu", "FORCE_OK %s", nm);
        }
        if ((ok + fail) % 10 == 0) logmsg("force progress", (unsigned)(ok + fail));
    }
    logmsg("force ok", (unsigned)ok);
    logmsg("force fail", (unsigned)fail);
    (*env)->DeleteLocalRef(env, fc);
    if (cn) (*env)->DeleteLocalRef(env, cn);
    (*env)->DeleteLocalRef(env, dl);
    (*env)->DeleteLocalRef(env, p);
    (*env)->DeleteLocalRef(env, o);
    (*env)->DeleteLocalRef(env, dcl);
    return ok;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static unsigned long parse_hex(char **p) {
    unsigned long v = 0;
    while (hexval(**p) >= 0) { v = v * 16 + (unsigned long)hexval(**p); (*p)++; }
    return v;
}

extern void *malloc(unsigned long);
extern void free(void *);
extern long pread(int fd, void *buf, unsigned long count, long offset);
extern void *memcpy(void *dst, const void *src, unsigned long n);
extern int prctl(int op, ...);

static int dump_own_dexes(void) {
    static const char DIR[] = "/data/user/0/com.hongen.app.word/files/";
    logmsg("ddump start", 0);
    { int dr = prctl(4, 1, 0, 0, 0); logmsg("ddump dumpable", (unsigned)dr); }
    int mfd = open("/proc/self/maps", O_RDONLY, 0);
    if (mfd < 0) { logmsg("ddump nomaps", 0); return -1; }
    static char maps[2 * 1024 * 1024];
    int n = 0;
    for (;;) {
        long r = read(mfd, maps + n, (unsigned long)(sizeof(maps) - n - 1));
        if (r <= 0) break;
        n += (int)r;
        if (n >= (int)sizeof(maps) - 1) break;
    }
    close(mfd);
    maps[n] = 0;
    int memfd = -1;
    extern int sigsetjmp(void *env, int savesigs);
    extern void siglongjmp(void *env, int val);
    static char jbuf[256];
    unsigned total = 0;
    int files = 0;
    char *line = maps;
    while (*line) {
        char *nl = line;
        while (*nl && *nl != 10) nl++;
        int last = (*nl == 0);
        *nl = 0;
        char *sp = line;
        unsigned long a = parse_hex(&sp);
        if (*sp == '-') sp++;
        unsigned long b = parse_hex(&sp);
        while (*sp == ' ') sp++;
        char perm0 = sp[0];
        while (*sp && *sp != ' ') sp++;
        while (*sp == ' ') sp++;
        char *path = sp;
        int keep = 0;
        unsigned long size = b > a ? b - a : 0;
        if (perm0 == 'r' && size >= 4096 && size <= 64UL * 1024 * 1024) {
            if (str_has(path, "scudo") || str_has(path, "dalvik") ||
                str_has(path, ".ss/")) keep = 1;
        }
        if (keep && total + (unsigned)size <= 900UL * 1024 * 1024 &&
            size <= 64UL * 1024 * 1024) {
            char *buf = (char *)malloc(size);
            if (buf) {
                if (sigsetjmp(jbuf, 1) == 0) {
                    memcpy(buf, (const void *)a, size);
                } else {
                    logmsg("ddump guard", (unsigned)a);
                    free(buf);
                    if (last) break;
                    line = nl + 1;
                    continue;
                }
                long got = (long)size;
                for (long i = 0; i + 120 < got; i++) {
                    if (buf[i] != 'd' || buf[i + 1] != 'e' || buf[i + 2] != 'x' ||
                        buf[i + 3] != 10 || buf[i + 4] != '0' ||
                        buf[i + 5] < '3' || buf[i + 5] > '9') continue;
                    unsigned fsz = (unsigned)(unsigned char)buf[i + 32] |
                        ((unsigned)(unsigned char)buf[i + 33] << 8) |
                        ((unsigned)(unsigned char)buf[i + 34] << 16) |
                        ((unsigned)(unsigned char)buf[i + 35] << 24);
                    unsigned hs = (unsigned)(unsigned char)buf[i + 36] |
                        ((unsigned)(unsigned char)buf[i + 37] << 8);
                    if (hs != 112 || fsz < 112 || i + fsz > (unsigned long)got)
                        continue;
                    char fn[96];
                    char *q = fn;
                    const char *d = DIR;
                    while (*d) *q++ = *d++;
                    *q++ = 'd'; *q++ = 'd'; *q++ = '_';
                    unsigned t = (unsigned)files;
                    char tb[8];
                    int tn = 0;
                    if (!t) tb[tn++] = '0';
                    while (t) { tb[tn++] = (char)('0' + t % 10); t /= 10; }
                    while (tn) *q++ = tb[--tn];
                    *q++ = '.'; *q++ = 'd'; *q++ = 'e'; *q++ = 'x';
                    *q = 0;
                    int wfd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                    if (wfd >= 0) {
                        write(wfd, buf + i, fsz);
                        close(wfd);
                        files++;
                    }
                    i += (long)fsz - 1;
                }
                total += (unsigned)got;
                free(buf);
            }
        }
        if (last) break;
        line = nl + 1;
    }
    close(memfd);
    logmsg("ddump files", (unsigned)files);
    return files;
}

static void *worker(void *arg) {
    (void)arg;
    JNIEnv *env = 0;
    logmsg("worker start", 0);
    sleep_s(25);
    jint rc = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, (void **)&env, 0) != JNI_OK) {
            logmsg("attach fail", 0);
            write_mark(0, 2);
            return 0;
        }
        logmsg("attached", 0);
    }
    jobject app = get_app(env);
    if (!app) {
        logmsg("no app", 0);
        write_mark(0, 3);
        return 0;
    }
    logmsg("app ok", 0);
    jclass ctx = (*env)->FindClass(env, "android/content/Context");
    jmethodID gcl = (*env)->GetMethodID(env, ctx, "getClassLoader",
                                        "()Ljava/lang/ClassLoader;");
    jobject loader = (*env)->CallObjectMethod(env, app, gcl);
    if ((*env)->ExceptionCheck(env) || !loader) {
        (*env)->ExceptionClear(env);
        logmsg("no loader", 0);
        write_mark(0, 4);
        return 0;
    }
    logmsg("loader ok", 0);
    log_obj(env, loader, "ctxloader");
    jobject alt = get_loadedapk_loader(env);
    log_obj(env, alt, "apkloader");
    jclass cl = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID lc = (*env)->GetMethodID(env, cl, "loadClass",
                                       "(Ljava/lang/String;)Ljava/lang/Class;");
    for (int i = 0; i < 6; i++) {
        int c = try_accept_privacy(env);
        logmsg("privacy attempt", (unsigned)c);
        sleep_s(6);
    }
    sleep_s(10);
    {
        jobject cands[4];
        int nc = 0;
        cands[nc++] = loader;
        if (alt) cands[nc++] = alt;
        jobject tcl = main_tccl(env);
        if (tcl) cands[nc++] = tcl;
        jobject al = act_loader(env);
        if (al) cands[nc++] = al;
        static const char *probes[2] = {
            "org.cocos2dx.lua.IHumanAndroid",
            "org.cocos2dx.lua.AppActivity"
        };
        jobject chosen = 0;
        for (int i = 0; i < nc && !chosen; i++) {
            log_obj(env, cands[i], "cand");
            for (int j = 0; j < 2 && !chosen; j++) {
                jobject c = probe_load(env, cands[i], lc, probes[j]);
                if (c) {
                    (*env)->DeleteLocalRef(env, c);
                    chosen = cands[i];
                    logmsg("probe hit", (unsigned)j);
                }
            }
        }
        if (chosen) loader = chosen;
        else logmsg("no probe loader", 0);
    }
    dexfile_probe(env, loader);
    run_force(env, loader, lc, 58);
    sleep_s(3);
    {
        jstring cn = (*env)->NewStringUTF(env, "org.cocos2dx.utils.PSNative");
        jobject pcls = cn ? (*env)->CallObjectMethod(env, loader, lc, cn) : 0;
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            pcls = 0;
            logmsg("psnative noload", 0);
        }
        if (pcls) {
            jmethodID sm = (*env)->GetStaticMethodID(env, (jclass)pcls,
                "setPrivacyAccepted", "(Z)V");
            if (sm) {
                (*env)->CallStaticVoidMethod(env, (jclass)pcls, sm, 1);
                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                logmsg("psnative set", 1);
            } else {
                (*env)->ExceptionClear(env);
                logmsg("psnative nomid", 0);
            }
            (*env)->DeleteLocalRef(env, pcls);
        }
        if (cn) (*env)->DeleteLocalRef(env, cn);
    }
    static char list[4 * 1024 * 1024];
    int len = read_all(LIST, list, sizeof(list));
    if (len <= 0) {
        logmsg("no list", 0);
        write_mark(0, 5);
        return 0;
    }
    logmsg("list bytes", (unsigned)len);
    unsigned ok = 0, err = 0;
    char *p = list;
    char *end = list + len;
    while (p < end) {
        char *nl = p;
        while (nl < end && *nl != '\n') nl++;
        if (nl > p) {
            char save = *nl;
            *nl = 0;
            jstring js = (*env)->NewStringUTF(env, p);
            if (js) {
                jobject c = (*env)->CallObjectMethod(env, loader, lc, js);
                if ((*env)->ExceptionCheck(env)) {
                    if (err < 5) {
                        __android_log_print(4, "injdu", "ERRCLASS %s", p);
                        (*env)->ExceptionDescribe(env);
                    }
                    (*env)->ExceptionClear(env);
                    err++;
                } else {
                    ok++;
                    if (c) (*env)->DeleteLocalRef(env, c);
                }
                (*env)->DeleteLocalRef(env, js);
            } else {
                (*env)->ExceptionClear(env);
                err++;
            }
            *nl = save;
            if ((ok + err) % 2000 == 0) logmsg("progress", ok + err);
        }
        p = nl + 1;
    }
    logmsg("done ok", ok);
    logmsg("done err", err);
    write_mark(ok, err);
    return 0;
}

__attribute__((constructor)) static void ctor(void) {
    logmsg("ctor", 0);
    getvms_fn f = find_getvms();
    if (!f) { logmsg("no getvms", 0); return; }
    JavaVM *vm = 0;
    jsize n = 0;
    jint r = f(&vm, 1, &n);
    logmsg("getvms rc", (unsigned)r);
    probe_libart();
    install_dc_hook();
    if (r == 0 && vm) {
        g_vm = vm;
        start_worker();
    }
}

__attribute__((visibility("default")))
jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    g_vm = vm;
    logmsg("jnionload", 0);
    if (!g_started) start_worker();
    void *h = dlopen("libcocos2dlua.so", RTLD_NOW | RTLD_NOLOAD);
    if (h) {
        void *f = dlsym(h, "JNI_OnLoaX");
        if (f) {
            logmsg("forward cocos", 0);
            return ((jint (*)(JavaVM *, void *))f)(vm, reserved);
        }
        logmsg("fwd miss", 0);
    } else {
        logmsg("cocos handle miss", 0);
    }
    return JNI_VERSION_1_6;
}
