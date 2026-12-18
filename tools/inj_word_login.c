/* Test-only word login driver, loaded via DT_NEEDED (same lane as inj_du.c).
 * In-process because redroid's frozen renderer drops external input taps.
 * Calls IHumanAndroid.showLoginView in the running self-build app, dumps the
 * native view tree, fills the phone number from files/login_phone.txt and
 * clicks the send-code button; if files/login_code.txt exists it also fills
 * the code and clicks login. Logs to files/login_log.txt.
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
    if (fd >= 0) {
        write(fd, buf, (unsigned long)len);
        close(fd);
    }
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
    char num[16];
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
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = 0;
}

static void bputs(char **p, char *end, const char *s) {
    while (s && *s && *p < end - 1) *(*p)++ = *s++;
    *(*p) = 0;
}

static void bputc(char **p, char *end, char c) {
    if (*p < end - 1) { *(*p)++ = c; *(*p) = 0; }
}

static void bnum(char **p, char *end, long v) {
    char t[24]; int n = 0;
    if (v < 0) { bputc(p, end, '-'); v = -v; }
    if (!v) t[n++] = '0';
    while (v) { t[n++] = (char)('0' + v % 10); v /= 10; }
    while (n) bputc(p, end, t[--n]);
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

static void get_class_name(JNIEnv *env, jobject o, char *out, int cap) {
    out[0] = 0;
    if (!o) return;
    jclass c = (*env)->GetObjectClass(env, o);
    jclass ccls = (*env)->FindClass(env, "java/lang/Class");
    jmethodID nm = (ccls && c) ? (*env)->GetMethodID(env, ccls, "getName",
                                                     "()Ljava/lang/String;") : 0;
    jstring ns = nm ? (*env)->CallObjectMethod(env, c, nm) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ns = 0; }
    if (ns) {
        const char *u = (*env)->GetStringUTFChars(env, ns, 0);
        if (u) {
            int i = 0;
            while (u[i] && i < cap - 1) { out[i] = u[i]; i++; }
            out[i] = 0;
            (*env)->ReleaseStringUTFChars(env, ns, u);
        }
        (*env)->DeleteLocalRef(env, ns);
    }
    if (ccls) (*env)->DeleteLocalRef(env, ccls);
    if (c) (*env)->DeleteLocalRef(env, c);
}

static jobject get_activity_record_activity(JNIEnv *env, int index, jboolean *found) {
    if (found) *found = 0;
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { (*env)->ExceptionClear(env); return 0; }
    jmethodID cur = (*env)->GetStaticMethodID(
        env, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject th = cur ? (*env)->CallStaticObjectMethod(env, at, cur) : 0;
    jfieldID fm = (*env)->GetFieldID(env, at, "mActivities",
                                     "Landroid/util/ArrayMap;");
    jobject map = fm ? (*env)->GetObjectField(env, th, fm) : 0;
    if ((*env)->ExceptionCheck(env) || !map) {
        (*env)->ExceptionClear(env);
        if (at) (*env)->DeleteLocalRef(env, at);
        return 0;
    }
    jclass am = (*env)->FindClass(env, "android/util/ArrayMap");
    jmethodID sz = (*env)->GetMethodID(env, am, "size", "()I");
    jmethodID va = (*env)->GetMethodID(env, am, "valueAt", "(I)Ljava/lang/Object;");
    jclass rc = (*env)->FindClass(env, "android/app/ActivityThread$ActivityClientRecord");
    jfieldID fa = (*env)->GetFieldID(env, rc, "activity", "Landroid/app/Activity;");
    jint n = sz ? (*env)->CallIntMethod(env, map, sz) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
    jobject act = 0;
    if (index >= 0 && index < n) {
        jobject per = va ? (*env)->CallObjectMethod(env, map, va, index) : 0;
        if (!(*env)->ExceptionCheck(env) && per) {
            act = fa ? (*env)->GetObjectField(env, per, fa) : 0;
        } else if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        if (per) (*env)->DeleteLocalRef(env, per);
    }
    if (act && found) *found = 1;
    (*env)->DeleteLocalRef(env, map);
    (*env)->DeleteLocalRef(env, at);
    return act;
}

static int activity_count(JNIEnv *env) {
    jclass at = (*env)->FindClass(env, "android/app/ActivityThread");
    if (!at) { (*env)->ExceptionClear(env); return -1; }
    jmethodID cur = (*env)->GetStaticMethodID(
        env, at, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject th = cur ? (*env)->CallStaticObjectMethod(env, at, cur) : 0;
    jfieldID fm = (*env)->GetFieldID(env, at, "mActivities", "Landroid/util/ArrayMap;");
    jobject map = fm ? (*env)->GetObjectField(env, th, fm) : 0;
    jint n = 0;
    if (map) {
        jclass am = (*env)->FindClass(env, "android/util/ArrayMap");
        jmethodID sz = (*env)->GetMethodID(env, am, "size", "()I");
        n = sz ? (*env)->CallIntMethod(env, map, sz) : 0;
        (*env)->DeleteLocalRef(env, am);
        (*env)->DeleteLocalRef(env, map);
    }
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
    (*env)->DeleteLocalRef(env, at);
    return (int)n;
}

static void view_text(JNIEnv *env, jobject view, jmethodID gt, char *out, int cap) {
    out[0] = 0;
    if (!gt) return;
    jobject cs = (*env)->CallObjectMethod(env, view, gt);
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); cs = 0; }
    if (!cs) return;
    jclass oc = (*env)->FindClass(env, "java/lang/Object");
    jmethodID ts = oc ? (*env)->GetMethodID(env, oc, "toString",
                                            "()Ljava/lang/String;") : 0;
    jstring s = ts ? (*env)->CallObjectMethod(env, cs, ts) : 0;
    if (s && !(*env)->ExceptionCheck(env)) {
        const char *u = (*env)->GetStringUTFChars(env, s, 0);
        if (u) {
            int i = 0;
            while (u[i] && i < cap - 1) { out[i] = u[i]; i++; }
            out[i] = 0;
            (*env)->ReleaseStringUTFChars(env, s, u);
        }
    }
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    if (s) (*env)->DeleteLocalRef(env, s);
    if (oc) (*env)->DeleteLocalRef(env, oc);
    (*env)->DeleteLocalRef(env, cs);
}

static void walk_dump(JNIEnv *env, jobject view, int depth, char **p, char *end) {
    if (!view || depth > 40) return;
    jclass vcls = (*env)->GetObjectClass(env, view);
    jclass vc = (*env)->FindClass(env, "android/view/View");
    jclass tvc = (*env)->FindClass(env, "android/widget/TextView");
    jclass edc = (*env)->FindClass(env, "android/widget/EditText");
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    char cname[160]; get_class_name(env, view, cname, sizeof(cname));
    // shorten to last segment
    const char *shortn = cname;
    for (const char *q = cname; *q; q++) if (*q == '.') shortn = q + 1;

    char text[256]; text[0] = 0;
    jmethodID gt = (tvc && tvc && (*env)->IsInstanceOf(env, view, tvc))
        ? (*env)->GetMethodID(env, tvc, "getText", "()Ljava/lang/CharSequence;") : 0;
    if (gt) view_text(env, view, gt, text, sizeof(text));
    char hint[256]; hint[0] = 0;
    if (tvc && (*env)->IsInstanceOf(env, view, tvc)) {
        jmethodID gh = (*env)->GetMethodID(env, tvc, "getHint", "()Ljava/lang/CharSequence;");
        if (gh) view_text(env, view, gh, hint, sizeof(hint));
    }
    int w = 0, h = 0, vis = -1, id = -1;
    if (vc) {
        jmethodID gw = (*env)->GetMethodID(env, vc, "getWidth", "()I");
        jmethodID ghh = (*env)->GetMethodID(env, vc, "getHeight", "()I");
        jmethodID gv = (*env)->GetMethodID(env, vc, "getVisibility", "()I");
        jmethodID gi = (*env)->GetMethodID(env, vc, "getId", "()I");
        if (gw) w = (*env)->CallIntMethod(env, view, gw);
        if (ghh) h = (*env)->CallIntMethod(env, view, ghh);
        if (gv) vis = (*env)->CallIntMethod(env, view, gv);
        if (gi) id = (*env)->CallIntMethod(env, view, gi);
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    }
    int isedit = (edc && (*env)->IsInstanceOf(env, view, edc)) ? 1 : 0;
    int istext = (tvc && (*env)->IsInstanceOf(env, view, tvc)) ? 1 : 0;
    if (istext || isedit) {
        bputs(p, end, "VIEW d"); bnum(p, end, depth);
        bputs(p, end, " "); bputs(p, end, shortn);
        bputs(p, end, " id"); bnum(p, end, id);
        bputs(p, end, " "); bnum(p, end, w); bputc(p, end, 'x'); bnum(p, end, h);
        bputs(p, end, " vis"); bnum(p, end, vis);
        if (text[0]) { bputs(p, end, " text=["); bputs(p, end, text); bputc(p, end, ']'); }
        if (hint[0]) { bputs(p, end, " hint=["); bputs(p, end, hint); bputc(p, end, ']'); }
        if (isedit) bputs(p, end, " EDIT");
        bputc(p, end, '\n');
    }
    if (vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    walk_dump(env, ch, depth + 1, p, end);
                    (*env)->DeleteLocalRef(env, ch);
                }
            }
        }
    }
    if (vg) (*env)->DeleteLocalRef(env, vg);
    if (edc) (*env)->DeleteLocalRef(env, edc);
    if (tvc) (*env)->DeleteLocalRef(env, tvc);
    if (vc) (*env)->DeleteLocalRef(env, vc);
    if (vcls) (*env)->DeleteLocalRef(env, vcls);
}

static void dump_ui(JNIEnv *env, const char *tag) {
    static char g_buf[131072];
    char *p = g_buf, *end = g_buf + sizeof(g_buf) - 4;
    *p = 0;
    bputs(&p, end, "==== UI "); bputs(&p, end, tag); bputs(&p, end, " ====\n");
    int n = activity_count(env);
    bputs(&p, end, "activities="); bnum(&p, end, n); bputc(&p, end, '\n');
    for (int i = 0; i < n && i < 16; i++) {
        jboolean found = 0;
        jobject act = get_activity_record_activity(env, i, &found);
        if (!act) continue;
        char cname[160]; get_class_name(env, act, cname, sizeof(cname));
        bputs(&p, end, "ACT "); bputs(&p, end, cname); bputc(&p, end, '\n');
        jclass ac = (*env)->FindClass(env, "android/app/Activity");
        jmethodID gw = ac ? (*env)->GetMethodID(env, ac, "getWindow", "()Landroid/view/Window;") : 0;
        jobject win = gw ? (*env)->CallObjectMethod(env, act, gw) : 0;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); win = 0; }
        jobject dec = 0;
        if (win) {
            jclass wc = (*env)->FindClass(env, "android/view/Window");
            jmethodID gd = wc ? (*env)->GetMethodID(env, wc, "getDecorView", "()Landroid/view/View;") : 0;
            dec = gd ? (*env)->CallObjectMethod(env, win, gd) : 0;
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); dec = 0; }
            if (wc) (*env)->DeleteLocalRef(env, wc);
            (*env)->DeleteLocalRef(env, win);
        }
        if (dec) {
            walk_dump(env, dec, 0, &p, end);
            (*env)->DeleteLocalRef(env, dec);
        }
        if (ac) (*env)->DeleteLocalRef(env, ac);
        (*env)->DeleteLocalRef(env, act);
    }
    int len = (int)(p - g_buf);
    raw_write(LOGF, g_buf, len, 0);
    __android_log_print(4, "injlogin", "dump %s bytes %d", tag, len);
}

static jobject find_edit_rec(JNIEnv *env, jobject view, int depth, int want_index,
                             int *seen) {
    if (!view || depth > 40) return 0;
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    jclass edc = (*env)->FindClass(env, "android/widget/EditText");
    jobject res = 0;
    if (edc && (*env)->IsInstanceOf(env, view, edc)) {
        if (*seen == want_index) {
            res = (*env)->NewLocalRef(env, view);
        }
        (*seen)++;
    }
    if (!res && vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n && !res; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    res = find_edit_rec(env, ch, depth + 1, want_index, seen);
                    (*env)->DeleteLocalRef(env, ch);
                }
            }
        }
    }
    if (vg) (*env)->DeleteLocalRef(env, vg);
    if (edc) (*env)->DeleteLocalRef(env, edc);
    return res;
}

static jobject current_decor(JNIEnv *env, char *actname, int actcap) {
    int n = activity_count(env);
    for (int i = n - 1; i >= 0; i--) {
        jboolean found = 0;
        jobject act = get_activity_record_activity(env, i, &found);
        if (!act) continue;
        get_class_name(env, act, actname, actcap);
        jclass ac = (*env)->FindClass(env, "android/app/Activity");
        jmethodID mfin = ac ? (*env)->GetMethodID(env, ac, "isFinishing", "()Z") : 0;
        jboolean fin = mfin ? (*env)->CallBooleanMethod(env, act, mfin) : 0;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); fin = 0; }
        jobject dec = 0;
        if (!fin) {
            jmethodID gw = ac ? (*env)->GetMethodID(env, ac, "getWindow", "()Landroid/view/Window;") : 0;
            jobject win = gw ? (*env)->CallObjectMethod(env, act, gw) : 0;
            if (win) {
                jclass wc = (*env)->FindClass(env, "android/view/Window");
                jmethodID gd = wc ? (*env)->GetMethodID(env, wc, "getDecorView", "()Landroid/view/View;") : 0;
                dec = gd ? (*env)->CallObjectMethod(env, win, gd) : 0;
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); dec = 0; }
                if (wc) (*env)->DeleteLocalRef(env, wc);
                (*env)->DeleteLocalRef(env, win);
            }
        }
        if (ac) (*env)->DeleteLocalRef(env, ac);
        (*env)->DeleteLocalRef(env, act);
        if (dec) return dec;
    }
    return 0;
}

static jobject decor_of_activity(JNIEnv *env, jobject act) {
    jclass ac = (*env)->FindClass(env, "android/app/Activity");
    jmethodID gw = ac ? (*env)->GetMethodID(env, ac, "getWindow", "()Landroid/view/Window;") : 0;
    jobject win = gw ? (*env)->CallObjectMethod(env, act, gw) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); win = 0; }
    jobject dec = 0;
    if (win) {
        jclass wc = (*env)->FindClass(env, "android/view/Window");
        jmethodID gd = wc ? (*env)->GetMethodID(env, wc, "getDecorView", "()Landroid/view/View;") : 0;
        dec = gd ? (*env)->CallObjectMethod(env, win, gd) : 0;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); dec = 0; }
        if (wc) (*env)->DeleteLocalRef(env, wc);
        (*env)->DeleteLocalRef(env, win);
    }
    if (ac) (*env)->DeleteLocalRef(env, ac);
    return dec;
}

static jobject find_decor_want(JNIEnv *env, const char *want, char *actname, int cap) {
    int n = activity_count(env);
    int pick = -1, fallback = -1;
    for (int i = 0; i < n; i++) {
        jboolean found = 0;
        jobject act = get_activity_record_activity(env, i, &found);
        if (!act) continue;
        char nm[160]; get_class_name(env, act, nm, sizeof(nm));
        if (want && str_has(nm, want)) { pick = i; (*env)->DeleteLocalRef(env, act); break; }
        if (fallback < 0) fallback = i;
        (*env)->DeleteLocalRef(env, act);
    }
    int idx = pick >= 0 ? pick : fallback;
    if (idx < 0) return 0;
    jboolean found = 0;
    jobject act = get_activity_record_activity(env, idx, &found);
    if (!act) return 0;
    get_class_name(env, act, actname, cap);
    jobject dec = decor_of_activity(env, act);
    (*env)->DeleteLocalRef(env, act);
    return dec;
}

static jobject find_edit_by_hint_rec(JNIEnv *env, jobject view, int depth,
                                     const char *needle, int *count) {
    if (!view || depth > 40) return 0;
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    jclass edc = (*env)->FindClass(env, "android/widget/EditText");
    jclass tvc = (*env)->FindClass(env, "android/widget/TextView");
    jobject res = 0;
    if (edc && (*env)->IsInstanceOf(env, view, edc)) {
        char hint[256]; hint[0] = 0;
        if (tvc) {
            jmethodID gh = (*env)->GetMethodID(env, tvc, "getHint", "()Ljava/lang/CharSequence;");
            if (gh) view_text(env, view, gh, hint, sizeof(hint));
        }
        if (count) (*count)++;
        if (hint[0] && str_has(hint, needle)) res = (*env)->NewLocalRef(env, view);
    }
    if (!res && vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n && !res; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    res = find_edit_by_hint_rec(env, ch, depth + 1, needle, count);
                    (*env)->DeleteLocalRef(env, ch);
                }
            }
        }
    }
    if (vg) (*env)->DeleteLocalRef(env, vg);
    if (edc) (*env)->DeleteLocalRef(env, edc);
    if (tvc) (*env)->DeleteLocalRef(env, tvc);
    return res;
}

static jobject find_view_by_id_rec(JNIEnv *env, jobject view, int depth, int target) {
    if (!view || depth > 40) return 0;
    jclass vc = (*env)->FindClass(env, "android/view/View");
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    jobject res = 0;
    if (vc) {
        jmethodID gi = (*env)->GetMethodID(env, vc, "getId", "()I");
        jint id = gi ? (*env)->CallIntMethod(env, view, gi) : -1;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); id = -1; }
        if (id == target) res = (*env)->NewLocalRef(env, view);
    }
    if (!res && vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n && !res; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    res = find_view_by_id_rec(env, ch, depth + 1, target);
                    (*env)->DeleteLocalRef(env, ch);
                }
            }
        }
    }
    if (vc) (*env)->DeleteLocalRef(env, vc);
    if (vg) (*env)->DeleteLocalRef(env, vg);
    return res;
}

static int check_privacy_rec(JNIEnv *env, jobject view, int depth) {
    if (!view || depth > 40) return 0;
    jclass cb = (*env)->FindClass(env, "android/widget/CheckBox");
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    jclass tvc = (*env)->FindClass(env, "android/widget/TextView");
    int hit = 0;
    if (cb && (*env)->IsInstanceOf(env, view, cb)) {
        char text[256]; text[0] = 0;
        if (tvc) {
            jmethodID gt = (*env)->GetMethodID(env, tvc, "getText", "()Ljava/lang/CharSequence;");
            if (gt) view_text(env, view, gt, text, sizeof(text));
        }
        if (str_has(text, "同意") || str_has(text, "Agree") || str_has(text, "Privacy")) {
            jclass cc = (*env)->GetObjectClass(env, view);
            jmethodID sc = cc ? (*env)->GetMethodID(env, cc, "setChecked", "(Z)V") : 0;
            if (sc) {
                (*env)->CallVoidMethod(env, view, sc, 1);
                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                log_kv("check text", text);
                hit = 1;
            }
            if (cc) (*env)->DeleteLocalRef(env, cc);
        }
    }
    if (!hit && vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n && !hit; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    hit = check_privacy_rec(env, ch, depth + 1);
                    (*env)->DeleteLocalRef(env, ch);
                }
            }
        }
    }
    if (cb) (*env)->DeleteLocalRef(env, cb);
    if (vg) (*env)->DeleteLocalRef(env, vg);
    if (tvc) (*env)->DeleteLocalRef(env, tvc);
    return hit;
}

static jobject find_privacy_cb_rec(JNIEnv *env, jobject view, int depth) {
    if (!view || depth > 40) return 0;
    jclass cb = (*env)->FindClass(env, "android/widget/CheckBox");
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    jclass tvc = (*env)->FindClass(env, "android/widget/TextView");
    jobject res = 0;
    if (cb && (*env)->IsInstanceOf(env, view, cb)) {
        char text[256]; text[0] = 0;
        if (tvc) {
            jmethodID gt = (*env)->GetMethodID(env, tvc, "getText", "()Ljava/lang/CharSequence;");
            if (gt) view_text(env, view, gt, text, sizeof(text));
        }
        if (str_has(text, "同意") || str_has(text, "Agree") || str_has(text, "Privacy"))
            res = (*env)->NewLocalRef(env, view);
    }
    if (!res && vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n && !res; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    res = find_privacy_cb_rec(env, ch, depth + 1);
                    (*env)->DeleteLocalRef(env, ch);
                }
            }
        }
    }
    if (cb) (*env)->DeleteLocalRef(env, cb);
    if (vg) (*env)->DeleteLocalRef(env, vg);
    if (tvc) (*env)->DeleteLocalRef(env, tvc);
    return res;
}

static int get_r_id(JNIEnv *env, jobject loader, const char *cls, const char *field) {
    jclass cl = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID lc = cl ? (*env)->GetMethodID(env, cl, "loadClass",
                                            "(Ljava/lang/String;)Ljava/lang/Class;") : 0;
    jstring cn = (*env)->NewStringUTF(env, cls);
    jobject rc = (lc && cn) ? (*env)->CallObjectMethod(env, loader, lc, cn) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); rc = 0; }
    int out = -1;
    if (rc) {
        jfieldID fid = (*env)->GetStaticFieldID(env, (jclass)rc, field, "I");
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); fid = 0; }
        if (fid) {
            out = (int)(*env)->GetStaticIntField(env, (jclass)rc, fid);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); out = -1; }
        }
    }
    if (rc) (*env)->DeleteLocalRef(env, rc);
    if (cn) (*env)->DeleteLocalRef(env, cn);
    if (cl) (*env)->DeleteLocalRef(env, cl);
    return out;
}

static int click_by_id(JNIEnv *env, jobject decor, int target) {
    jobject v = find_view_by_id_rec(env, decor, 0, target);
    if (!v) { log_kvi("btn not found", target); return 0; }
    jclass vc = (*env)->FindClass(env, "android/view/View");
    jmethodID ge = vc ? (*env)->GetMethodID(env, vc, "isEnabled", "()Z") : 0;
    jmethodID pc = vc ? (*env)->GetMethodID(env, vc, "performClick", "()Z") : 0;
    int en = ge ? (int)(*env)->CallBooleanMethod(env, v, ge) : -1;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); en = -1; }
    log_kvi("btn enabled", en);
    jboolean r = pc ? (*env)->CallBooleanMethod(env, v, pc) : 0;
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); r = 0; }
    log_kvi("btn click", (int)r);
    if (vc) (*env)->DeleteLocalRef(env, vc);
    (*env)->DeleteLocalRef(env, v);
    return (int)r;
}

static int set_edit_text(JNIEnv *env, jobject view, const char *text) {
    if (!view) return 0;
    jclass tvc = (*env)->FindClass(env, "android/widget/TextView");
    jmethodID st = tvc ? (*env)->GetMethodID(env, tvc, "setText",
                                             "(Ljava/lang/CharSequence;)V") : 0;
    if (!st) { (*env)->ExceptionClear(env); return 0; }
    jstring js = (*env)->NewStringUTF(env, text);
    if (js) {
        (*env)->CallVoidMethod(env, view, st, js);
        (*env)->DeleteLocalRef(env, js);
    }
    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return 0; }
    return 1;
}

static int click_text_rec(JNIEnv *env, jobject view, const char *word,
                          int depth, int *budget) {
    if (!view || depth > 40 || --(*budget) <= 0) return 0;
    jclass tv = (*env)->FindClass(env, "android/widget/TextView");
    jclass vg = (*env)->FindClass(env, "android/view/ViewGroup");
    int hit = 0;
    if (tv && (*env)->IsInstanceOf(env, view, tv)) {
        jmethodID gt = (*env)->GetMethodID(env, tv, "getText",
                                           "()Ljava/lang/CharSequence;");
        char text[256]; text[0] = 0;
        if (gt) view_text(env, view, gt, text, sizeof(text));
        if (text[0] && str_has(text, word)) {
            jclass vc = (*env)->FindClass(env, "android/view/View");
            jmethodID pc = (*env)->GetMethodID(env, vc, "performClick", "()Z");
            jmethodID pp = (*env)->GetMethodID(env, vc, "getParent", "()Landroid/view/ViewParent;");
            jobject chain[4] = {0, 0, 0, 0};
            chain[0] = (*env)->NewLocalRef(env, view);
            int clen = 1;
            while (clen < 4) {
                jobject par = (*env)->CallObjectMethod(env, chain[clen - 1], pp);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); par = 0; }
                if (!par) break;
                if (!(*env)->IsInstanceOf(env, par, vc)) {
                    (*env)->DeleteLocalRef(env, par); break;
                }
                chain[clen++] = par;
            }
            log_kv("click text", text);
            for (int lvl = 0; lvl < clen; lvl++) {
                jboolean r = pc ? (*env)->CallBooleanMethod(env, chain[lvl], pc) : 0;
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); r = 0; }
                if (r) { hit = 1; log_kvi("click hit lvl", lvl); break; }
            }
            for (int lvl = 0; lvl < clen; lvl++) {
                if (chain[lvl]) (*env)->DeleteLocalRef(env, chain[lvl]);
            }
            if (vc) (*env)->DeleteLocalRef(env, vc);
        }
    } else if (vg && (*env)->IsInstanceOf(env, view, vg)) {
        jmethodID gc = (*env)->GetMethodID(env, vg, "getChildCount", "()I");
        jmethodID ga = (*env)->GetMethodID(env, vg, "getChildAt", "(I)Landroid/view/View;");
        if (gc && ga) {
            jint n = (*env)->CallIntMethod(env, view, gc);
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); n = 0; }
            for (jint i = 0; i < n; i++) {
                jobject ch = (*env)->CallObjectMethod(env, view, ga, i);
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); break; }
                if (ch) {
                    int r = click_text_rec(env, ch, word, depth + 1, budget);
                    if (r) hit = 1;
                    (*env)->DeleteLocalRef(env, ch);
                }
                if (hit || *budget <= 0) break;
            }
        }
    }
    if (tv) (*env)->DeleteLocalRef(env, tv);
    if (vg) (*env)->DeleteLocalRef(env, vg);
    return hit;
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

static void mark_done(const char *why) {
    raw_write(DONE, why, (int)sizeof(why) - 1, 1);
}

static int wait_activity(JNIEnv *env, int max_s) {
    for (int i = 0; i < max_s; i++) {
        int n = activity_count(env);
        if (n > 0) return n;
        sleep_s(1);
    }
    return 0;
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

    int n = wait_activity(env, 60);
    log_kvi("activities after start", n);
    sleep_s(6);  // let Cocos settle

    jobject app = 0;
    jobject loader = get_app_loader(env, &app);
    if (!loader) { log_line("no app loader"); mark_done("noldr"); return; }
    jclass cl = (*env)->FindClass(env, "java/lang/ClassLoader");
    jmethodID lc = (*env)->GetMethodID(env, cl, "loadClass",
                                       "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring cn = (*env)->NewStringUTF(env, "org.cocos2dx.lua.IHumanAndroid");
    jobject ih = (*env)->CallObjectMethod(env, loader, lc, cn);
    if ((*env)->ExceptionCheck(env) || !ih) {
        (*env)->ExceptionClear(env);
        log_line("ihumanandroid noload");
        mark_done("noclass");
        return;
    }
    dump_ui(env, "before");

    jmethodID slv = (*env)->GetStaticMethodID(env, (jclass)ih, "showLoginView", "(II)Z");
    if (!slv) {
        (*env)->ExceptionClear(env);
        log_line("showLoginView nomid");
        mark_done("nomid");
        return;
    }
    jboolean r = (*env)->CallStaticBooleanMethod(env, (jclass)ih, slv, 0, 0);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        log_line("showLoginView exception");
    }
    log_kvi("showLoginView ret", (int)r);
    sleep_s(6);
    dump_ui(env, "after_show");

    char actname[160]; actname[0] = 0;
    jobject dec = find_decor_want(env, "Login", actname, sizeof(actname));
    log_kv("login act", actname);
    if (dec) {
        int seen = 0;
        jobject phone_edit = find_edit_by_hint_rec(env, dec, 0, "手机号", &seen);
        jobject cb_view = find_privacy_cb_rec(env, dec, 0);
        int btn_id = get_r_id(env, loader, "he.d$h", "login_or_rigister_btn");
        jobject btn_view = (btn_id > 0) ? find_view_by_id_rec(env, dec, 0, btn_id) : 0;
        log_kvi("edits", seen);
        log_kvi("btn id", btn_id);
        log_kvi("has phone", phone_edit ? 1 : 0);
        log_kvi("has cb", cb_view ? 1 : 0);
        log_kvi("has btn", btn_view ? 1 : 0);
        jclass cl2 = (*env)->FindClass(env, "java/lang/ClassLoader");
        jmethodID lc2 = cl2 ? (*env)->GetMethodID(env, cl2, "loadClass",
                                                  "(Ljava/lang/String;)Ljava/lang/Class;") : 0;
        jstring mc = (*env)->NewStringUTF(env, "ztest.MainOp");
        jobject mo = (lc2 && mc) ? (*env)->CallObjectMethod(env, loader, lc2, mc) : 0;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); mo = 0; }
        jmethodID ru = mo ? (*env)->GetStaticMethodID(env, (jclass)mo, "runOnUi",
                             "(Landroid/view/View;Landroid/view/View;Ljava/lang/String;Landroid/view/View;)V") : 0;
        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ru = 0; }
        if (ru && phone_edit && cb_view && btn_view) {
            jstring jp = (*env)->NewStringUTF(env, phone);
            (*env)->CallStaticVoidMethod(env, (jclass)mo, ru, phone_edit, cb_view, jp, btn_view);
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionDescribe(env);
                (*env)->ExceptionClear(env);
                log_line("runOnUi exception");
            } else {
                log_line("runOnUi posted");
            }
            if (jp) (*env)->DeleteLocalRef(env, jp);
        } else {
            log_line("runOnUi unavailable");
        }
        if (phone_edit) (*env)->DeleteLocalRef(env, phone_edit);
        if (cb_view) (*env)->DeleteLocalRef(env, cb_view);
        if (btn_view) (*env)->DeleteLocalRef(env, btn_view);
        if (mo) (*env)->DeleteLocalRef(env, mo);
        if (mc) (*env)->DeleteLocalRef(env, mc);
        if (cl2) (*env)->DeleteLocalRef(env, cl2);
        sleep_s(3);
        dump_ui(env, "after_click");
        (*env)->DeleteLocalRef(env, dec);
    } else {
        log_line("no login decor");
    }
    sleep_s(8);
    dump_ui(env, "after_send");
    mark_done("sms");

    if (code[0]) {
        sleep_s(2);
        dec = find_decor_want(env, "Login", actname, sizeof(actname));
        log_kv("code act", actname);
        if (dec) {
            int vcode_id = get_r_id(env, loader, "he.d$h", "verify_code_text");
            int btn_id = get_r_id(env, loader, "he.d$h", "login_or_rigister_btn");
            jobject code_view = (vcode_id > 0) ? find_view_by_id_rec(env, dec, 0, vcode_id) : 0;
            jobject btn_view = (btn_id > 0) ? find_view_by_id_rec(env, dec, 0, btn_id) : 0;
            log_kvi("vcode id", vcode_id);
            log_kvi("btn id", btn_id);
            log_kvi("has code view", code_view ? 1 : 0);
            log_kvi("has btn", btn_view ? 1 : 0);
            jclass cl3 = (*env)->FindClass(env, "java/lang/ClassLoader");
            jmethodID lc3 = cl3 ? (*env)->GetMethodID(env, cl3, "loadClass",
                                                      "(Ljava/lang/String;)Ljava/lang/Class;") : 0;
            jstring mc3 = (*env)->NewStringUTF(env, "ztest.MainOp");
            jobject mo3 = (lc3 && mc3) ? (*env)->CallObjectMethod(env, loader, lc3, mc3) : 0;
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); mo3 = 0; }
            jmethodID ru3 = mo3 ? (*env)->GetStaticMethodID(env, (jclass)mo3, "runOnUi",
                                 "(Landroid/view/View;ILjava/lang/String;Landroid/view/View;)V") : 0;
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); ru3 = 0; }
            if (ru3 && code_view && btn_view) {
                jstring jc = (*env)->NewStringUTF(env, code);
                (*env)->CallStaticVoidMethod(env, (jclass)mo3, ru3, code_view, 0, jc, btn_view);
                if ((*env)->ExceptionCheck(env)) {
                    (*env)->ExceptionDescribe(env);
                    (*env)->ExceptionClear(env);
                    log_line("code runOnUi exception");
                } else {
                    log_line("code runOnUi posted");
                }
                if (jc) (*env)->DeleteLocalRef(env, jc);
            } else {
                log_line("code runOnUi unavailable");
            }
            if (code_view) (*env)->DeleteLocalRef(env, code_view);
            if (btn_view) (*env)->DeleteLocalRef(env, btn_view);
            if (mo3) (*env)->DeleteLocalRef(env, mo3);
            if (mc3) (*env)->DeleteLocalRef(env, mc3);
            if (cl3) (*env)->DeleteLocalRef(env, cl3);
            sleep_s(5);
            dump_ui(env, "after_login");
            (*env)->DeleteLocalRef(env, dec);
        }
        mark_done("login");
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
            log_line("attach fail");
            return 0;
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
    jsize n = 0;
    jint r = f(&vm, 1, &n);
    log_kvi("getvms rc", (int)r);
    if (r == 0 && vm) {
        g_vm = vm;
        start_worker();
    }
}
