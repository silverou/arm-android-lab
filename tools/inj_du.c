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
    {
        jobject chosen = try_loader(env, loader, lc);
        if (!chosen && alt) chosen = try_loader(env, alt, lc);
        if (!chosen) chosen = find_loader_by_field(env, app, cl, lc);
        if (chosen) {
            loader = chosen;
            logmsg("chosen", 1);
        } else {
            logmsg("no loader can load AppActivity", 0);
        }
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
