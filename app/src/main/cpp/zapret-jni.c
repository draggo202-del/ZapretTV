#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <android/log.h>

#define LOG_TAG "ZapretJni"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

/* tpws (zapret) entry points */
extern int main(int argc, char *argv[]);
extern void tpws_request_stop(void);
#ifdef ANDROID_APP
/* ZapretTV: TCP DNS resolver server list (see tpws/resolver.c) */
extern char tpws_dns_tcp_servers[256];
#endif

static pthread_mutex_t proxy_mutex = PTHREAD_MUTEX_INITIALIZER;
static int proxy_started = 0;
static int proxy_running = 0;

JNIEXPORT jint JNICALL
Java_io_github_romanvht_byedpi_core_ByeDpiProxy_jniStartProxy(JNIEnv *env, __attribute__((unused)) jobject thiz, jobjectArray args) {
    pthread_mutex_lock(&proxy_mutex);
    if (proxy_started) {
        pthread_mutex_unlock(&proxy_mutex);
        LOGI("proxy process already used");
        return -1;
    }
    proxy_started = 1;
    pthread_mutex_unlock(&proxy_mutex);

    int argc = args ? (*env)->GetArrayLength(env, args) : 0;
    char **argv = calloc((size_t)argc + 1, sizeof(char *));
    int result = -1;
    if (!argv) {
        return result;
    }

    for (int i = 0; i < argc; i++) {
        jstring arg = (jstring)(*env)->GetObjectArrayElement(env, args, i);
        if (!arg) {
            goto cleanup;
        }

        const char *arg_str = (*env)->GetStringUTFChars(env, arg, NULL);
        if (arg_str) {
            argv[i] = strdup(arg_str);
            (*env)->ReleaseStringUTFChars(env, arg, arg_str);
        }
        (*env)->DeleteLocalRef(env, arg);
        if (!argv[i]) {
            goto cleanup;
        }
    }

    // ZapretTV: extract app-specific options before passing args to tpws.
    //   --dns-tcp=ip[:port][,ip[:port]...]  upstream DNS-over-TCP servers
    {
        int out = 1; // keep argv[0]
        for (int i = 1; i < argc; i++) {
            if (strncmp(argv[i], "--dns-tcp=", 10) == 0) {
                snprintf(tpws_dns_tcp_servers, sizeof(tpws_dns_tcp_servers), "%s", argv[i] + 10);
                free(argv[i]);
                continue;
            }
            argv[out++] = argv[i];
        }
        for (int i = out; i <= argc; i++) argv[i] = NULL;
        argc = out;
    }

    LOGI("starting tpws with %d args", argc);
    pthread_mutex_lock(&proxy_mutex);
    proxy_running = 1;
    pthread_mutex_unlock(&proxy_mutex);

    result = main(argc, argv);

    pthread_mutex_lock(&proxy_mutex);
    proxy_running = 0;
    pthread_mutex_unlock(&proxy_mutex);
    LOGI("tpws return code %d", result);

cleanup:
    for (int i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return result;
}

JNIEXPORT jint JNICALL
Java_io_github_romanvht_byedpi_core_ByeDpiProxy_jniStopProxy(__attribute__((unused)) JNIEnv *env, __attribute__((unused)) jobject thiz) {
    LOGI("send stop to tpws");
    pthread_mutex_lock(&proxy_mutex);
    int result = proxy_running ? 0 : -1;
    pthread_mutex_unlock(&proxy_mutex);
    if (result == 0) {
        tpws_request_stop();
    }
    return result;
}
