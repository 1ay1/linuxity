// For colocate.sh: a run of forks, then threads that compute.
#include <pthread.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void* spin(void* arg) {
    (void)arg;
    struct timespec t0, t;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (volatile unsigned long i = 0;; ++i) {
        if ((i & 0xfffff) == 0) {
            clock_gettime(CLOCK_MONOTONIC, &t);
            if (t.tv_sec - t0.tv_sec >= 20) break;
        }
    }
    return 0;
}

int main(void) {
    for (int i = 0; i < 60; ++i) {
        const pid_t p = fork();
        if (p == 0) _exit(0);
        int st;
        waitpid(p, &st, 0);
    }
    pthread_t th[3];
    for (int i = 0; i < 3; ++i) pthread_create(&th[i], 0, spin, 0);
    puts("burn");
    fflush(stdout);
    spin(0);
    return 0;
}
