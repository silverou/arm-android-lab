/* Test-only word login driver using the proven Java bridge path from the
 * Pinyin flow: IHumanAndroid.sendSMSWithMobile / loginWithMobile. No UI taps.
 * Loaded via DT_NEEDED; phone/code come from files/login_phone.txt and
 * files/login_code.txt. Logs to files/login_log.txt with a login_done marker.
 */
#include <jni.h>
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

#define DIR "/data/user/0/com.hongen.app.word/files/"
#define LOGF DIR "login_log.txt"
#define DONE DIR "login_done"
#define PHONEF DIR "login_phone.txt"
#define CODEF DIR "login_code.txt"

static JavaVM *g_vm;
static int g_started;

typedef jint (*getvms_fn)(JavaVM **, jsize, jsize *);

static void sleep_s(unsigned s) {
    struct { long sec; long nsec; } ts;
    ts.sec = (long)s; ts.nsec = 0;
    nanosleep(&ts, 0);
}

static void raw_write(const char *path, const char *buf, int len, int trunc) {
    int fd = open(path, O_WRONLY | O_CREAT | (trunc ? O_TRUNC : O_APPEND), 0644);
    if (fd >= 0) { write(fd, buf, (unsigned long)len); close(fd); }
}

static void log_line(const char *s) {
    char buf[512];
    int n = 0;
    while (s[n] && n < 510) { buf[n] = s[n]; n++; }
    buf[n++] = '\n';
    raw_write(LOGF, buf, n, 0);
    __android_log_print(4, "injlogin", "%s", s);
}

static void log_kv(const char *k, const char *v) {
    char buf[512];
    int n = 0;
    while (*k && n < 500) buf[n++] = *k++;
    buf[n++] = '=';
    while (*v && n < 510) buf[n++] = *v++;
    buf[n] = 0;
    log_line(buf);
}

static void log_kvi(const char *k, int v) {
    char num[24];
    int m = 0;
    unsigned u = (v < 0) ? (unsigned)(-v) : (unsigned)v;
    if (v < 0) num[m++] = '-';
    char t[16]; int tn = 0;
    if (!u) t[tn++] = '0';
    while (u) { t[tn++] = (char)('0' + u % 10); u /= 10; }
    while (tn) num[m++] = t[--tn];
    num[m] = 0;
    log_kv(k, num);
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

static void trim_eol(char *s) {
    int n = 0;
    while (s[n]) n++;
    while (n > 0 && (s[n-1] == '\n' || s[n-1] == '\r' ||
                     s[n-1] == ' ' || s[n-1] == '\t')) s[--n] = 0;
}

static void mark_done(const char *why) {
    raw_write(DONE, why, (int)sizeof(why) - 1, 1);
}

static getvms_fn find_getvms(void) {
    void *p = dlsym(0, "JNI_GetCreatedJavaVMs");
    if (p) return (getvms_fn)p;
    static const char *paths[] = {
        "/apex/com.android.art/lib64/libnativehelper.so",
        "libnativehelper.so",
        "/apex/com.android.art/lib64/libart.so",
        "libart.so", 0
    };
    for (int i = 0; paths[i]; i++) {
        void *h = dlopen(paths[i], 2);
        if (!h) continue;
        void *f = dlsym(h, "JNI_GetCreatedJavaVMs");
        if (f) return (getvms_fn)f;
    }
    return 0;
}

static jobject get_app_loader(JNIEnv *env, jobject *app_out) {
    if (app_out) *app_out = 0;
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { (*env)->ExceptionClear(env); return 0; }
    jmethodID mid = (*env)->GetStaticMethodID(
        env, at, "currentApplication", "()Landroid/app/Application;");
    jobject app = mid ? (*env)->CallStaticObjectMethod(env, at, mid) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); app = 0; }
    jobject loader = 0;
    if (app) {
        jclass cc = (*env)->FindClass(env, "android/content/Context");
        jmethodID gcl = cc ? (*env)->GetMethodID(env, cc, "getClassLoader",
                                                 "()Ljava/lang/ClassLoader;") : 0;
        loader = gcl ? (*env)->CallObjectMethod(env, app, gcl) : 0;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); loader = 0; }
        if (cc) (*env)->DeleteLocalRef(env, cc);
    }
    (*env)->DeleteLocalRef(env, at);
    if (app_out) *app_out = app; else if (app) (*env)->DeleteLocalRef(env, app);
    return loader;
}

static void call_bridge(JNIEnv *env, jobject loader, const char *method,
                        const char *arg1, const char *arg2) {
    jclass cl = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID lc = cl ? (*env)->GetMethodID(env, cl, "loadClass",
                                            "(Ljava/lang/String;)Ljava/lang/Class;") : 0;
    jstring cn = (*env)->NewStringUTF(env, "org.cocos2dx.lua.IHumanAndroid");
    jobject ih = (lc && cn) ? (*env)->CallObjectMethod(env, loader, lc, cn) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ih = 0; }
    if (!ih) { log_line("IHumanAndroid noload"); if (cn) (*env)->DeleteLocalRef(env, cn); if (cl) (*env)->DeleteLocalRef(env, cl); return; }

    jmethodID m3 = (*env)->GetStaticMethodID(env, (jclass)ih, method,
                                             "(Ljava/lang/String;Ljava/lang/String;I)V");
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m3 = 0; }
    if (m3 && arg1 && arg2) {
        jstring a1 = (*env)->NewStringUTF(env, arg1);
        jstring a2 = (*env)->NewStringUTF(env, arg2);
        (*env)->CallStaticVoidMethod(env, (jclass)ih, m3, a1, a2, 0);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionDescribe(env); (*env)->ExceptionClear(env);
            log_kv(method, "EXCEPTION");
        } else {
            log_kv(method, "OK");
        }
        if (a1) (*env)->DeleteLocalRef(env, a1);
        if (a2) (*env)->DeleteLocalRef(env, a2);
    } else {
        log_kv(method, "NOMETHOD");
    }
    if (ih) (*env)->DeleteLocalRef(env, ih);
    if (cn) (*env)->DeleteLocalRef(env, cn);
    if (cl) (*env)->DeleteLocalRef(env, cl);
}

static int ticket_written(void) {
    char buf[8192];
    int n = read_all("/data/user/0/com.hongen.app.word/files/mmkv/ihuman_account_tmp",
                     buf, sizeof(buf));
    if (n < 8) return 0;
    for (int i = 0; i + 7 < n; i++) {
        if (buf[i] == 6 && buf[i+1] == 't' && buf[i+2] == 'i' &&
            buf[i+3] == 'c' && buf[i+4] == 'k' && buf[i+5] == 'e' &&
            buf[i+6] == 't') return 1;
    }
    return 0;
}

static void wait_login_ticket(void) {
    int ok = 0;
    for (int i = 0; i < 30; i++) {
        sleep_s(1);
        if (ticket_written()) { ok = 1; break; }
    }
    log_kv("ticket_written", ok ? "yes" : "no");
    mark_done(ok ? "login_ok" : "login_fail");
}

static void do_login(JNIEnv *env) {
    char phone[64];
    int plen = read_all(PHONEF, phone, sizeof(phone));
    if (plen <= 0) {
        const char *d = "13662416252";
        int i = 0;
        while (d[i]) { phone[i] = d[i]; i++; }
        phone[i] = 0;
    } else {
        phone[plen] = 0;
        trim_eol(phone);
    }
    log_kv("phone", phone);
    char code[32];
    int clen = read_all(CODEF, code, sizeof(code));
    if (clen > 0) { code[clen] = 0; trim_eol(code); } else code[0] = 0;
    log_kv("code_len", code[0] ? "present" : "absent");

    int n = 0;
    for (int i = 0; i < 60; i++) {
        JNIEnv *e = 0;
        if ((*g_vm)->GetEnv(g_vm, (void **)&e, JNI_VERSION_1_6) != JNI_OK) { sleep_s(1); continue; }
        jclass at = (*e)->FindClass(e, "android/app/ActivityThread");
        if (!at) { (*e)->ExceptionClear(e); sleep_s(1); continue; }
        jmethodID cur = (*e)->GetStaticMethodID(e, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
        jobject th = cur ? (*e)->CallStaticObjectMethod(e, at, cur) : 0;
        jfieldID fm = (*e)->GetFieldID(e, at, "mActivities", "Landroid/util/ArrayMap;");
        jobject map = fm ? (*e)->GetObjectField(e, th, fm) : 0;
        if (map) {
            jclass am = (*e)->FindClass(e, "android/util/ArrayMap");
            jmethodID sz = am ? (*e)->GetMethodID(e, am, "size", "()I") : 0;
            n = sz ? (*e)->CallIntMethod(e, map, sz) : 0;
            (*e)->DeleteLocalRef(e, am);
            (*e)->DeleteLocalRef(e, map);
        }
        if ((*e)->ExceptionCheck(e)) { (*e)->ExceptionClear(e); n = 0; }
        (*e)->DeleteLocalRef(e, at);
        if (n > 0) break;
        sleep_s(1);
    }
    log_kvi("activities", n);
    sleep_s(8);

    jobject app = 0;
    jobject loader = get_app_loader(env, &app);
    if (!loader) { log_line("no loader"); mark_done("noldr"); return; }

    // Send SMS once, then poll the same app session for the user-supplied OTP
    // (GitHub step writes files/login_code.txt) and submit immediately.
    // Signature is sendSMSWithMobile(type, phone, id): "1"=register-or-login.
    call_bridge(env, loader, "sendSMSWithMobile", "1", phone);
    if (code[0]) {
        log_line("code already present; login immediately");
        call_bridge(env, loader, "loginWithMobile", phone, code);
        wait_login_ticket();
    } else {
        int got = 0;
        log_line("waiting for OTP file");
        for (int i = 0; i < 240; i++) {
            sleep_s(2);
            char c2[32];
            int n2 = read_all(CODEF, c2, sizeof(c2));
            if (n2 > 0) {
                c2[n2] = 0; trim_eol(c2);
                if (c2[0]) {
                    log_kv("otp file", c2);
                    call_bridge(env, loader, "loginWithMobile", phone, c2);
                    wait_login_ticket();
                    got = 1;
                    break;
                }
            }
        }
        if (!got) {
            log_line("otp timeout");
            mark_done("timeout");
        }
    }
    if (loader) (*env)->DeleteLocalRef(env, loader);
    if (app) (*env)->DeleteLocalRef(env, app);
}

static void *worker(void *arg) {
    (void)arg;
    log_line("worker start");
    sleep_s(8);
    JNIEnv *env = 0;
    jint rc = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_EDETACHED) {
        if ((*g_vm)->AttachCurrentThread(g_vm, (void **)&env, 0) != JNI_OK) {
            log_line("attach fail"); return 0;
        }
        log_line("attached");
    }
    do_login(env);
    return 0;
}

static void start_worker(void) {
    unsigned long tid;
    if (g_started) return;
    g_started = 1;
    pthread_create(&tid, 0, worker, 0);
}

__attribute__((constructor)) static void ctor(void) {
    log_line("ctor");
    getvms_fn f = find_getvms();
    if (!f) { log_line("no getvms"); return; }
    JavaVM *vm = 0;
    jsize cnt = 0;
    jint r = f(&vm, 1, &cnt);
    log_kvi("getvms rc", (int)r);
    if (r == 0 && vm) { g_vm = vm; start_worker(); }
}
