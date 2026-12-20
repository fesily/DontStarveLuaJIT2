#include <pthread.h>
#include <stdint.h>
#include <time.h>

// Called synchronously by the hosted Android guest, on its current thread.
double dj_thread_clock(uint64_t *id)
{
    struct timespec time;
    if (pthread_threadid_np(NULL, id) || clock_gettime(CLOCK_THREAD_CPUTIME_ID, &time))
        return -1;
    return time.tv_sec + time.tv_nsec * 1e-9;
}
