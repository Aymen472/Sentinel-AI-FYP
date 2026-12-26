// The packet reader of version 3.4, for a running capture: a small thread writes finished records out five times a second.
#include <pthread.h>
#include <unistd.h>
#define main read_capture
#include "../../v3_4/pk3s7.c"
#undef main
static void *flush(void *unused) {
    for (;;) {
        usleep(200000);
        fflush(stdout);
        if (vf) fflush(vf);
    }
    return unused;
}
int main(int argc, char **argv) {
    pthread_t t;
    pthread_create(&t, NULL, flush, NULL);
    return read_capture(argc, argv);
}
