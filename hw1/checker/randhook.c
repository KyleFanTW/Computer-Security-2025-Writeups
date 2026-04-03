#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
#include <pthread.h>

// Fixed binary output path to align with checker_sol.py
static const char *BIN_LOG_PATH = "/Users/kyle/pwn/checker/solution/randcalls.bin";

static FILE *logf = NULL;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

typedef int (*rand_t)(void);

int rand(void) {
    static rand_t real_rand = NULL;
    if (!real_rand) {
        real_rand = (rand_t)dlsym(RTLD_NEXT, "rand");
    }

    int r = real_rand ? real_rand() : 0;

    pthread_mutex_lock(&lock);
    if (!logf) logf = fopen(BIN_LOG_PATH, "ab");
    if (logf) {
        int32_t v = (int32_t)r;
        fwrite(&v, sizeof(v), 1, logf); // raw little-endian int32
        fflush(logf);
    }
    pthread_mutex_unlock(&lock);

    return r;
}