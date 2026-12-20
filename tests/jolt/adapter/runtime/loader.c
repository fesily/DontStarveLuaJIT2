#include <dlfcn.h>
#include <libproc.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int thread_count(void) {
    struct proc_taskinfo task;
    if (proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, &task, sizeof(task)) != sizeof(task)) return -1;
    return task.pti_threadnum;
}

int main(int argc, char **argv) {
    if (argc != 5) return 1;
    void *shim = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (!shim) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    void *(*load)(const char *, const char *) = dlsym(shim, "__macapk_arm64_native_load_abs");
    void *(*find)(const char *) = dlsym(shim, "__macapk_arm64_native_find_loaded");
    void *(*symbol)(void *, const char *) = dlsym(shim, "__macapk_arm64_native_dlsym");
    if (!load || !find || !symbol || !load(argv[2], "trigger.so")) {
        fprintf(stderr, "shim API or trigger load failed\n");
        return 1;
    }
    void *guest = find("guest.so");
    int (*probe)(uint32_t, float *, int (*)(void), int *) = guest ? symbol(guest, "probe") : NULL;
    if (!probe) {
        fprintf(stderr, "guest preload or probe lookup failed\n");
        return 1;
    }
    float y[2] = {0};
    int threads = !strcmp(argv[4], "4") ? 4 : 1;
    int counts[3] = {0};
    int rc = probe(threads, y, thread_count, counts);
    void *lib = dlopen(argv[3], RTLD_NOLOAD | RTLD_NOW);
    void *api = lib ? dlsym(lib, "dj_get_api") : NULL;
    Dl_info info;
    const char *provider = api && dladdr(api, &info) ? info.dli_fname : "none";
    printf("provider=%s guest_rc=%d y=%.8f,%.8f threads=%d observed=%d,%d,%d\n",
           provider, rc, y[0], y[1], threads, counts[0], counts[1], counts[2]);
    if (!strcmp(argv[4], "missing")) return lib || rc != 2;
    if (!strcmp(argv[4], "no-symbol")) return !lib || api || rc != 6;
    return strcmp(provider, argv[3]) || rc || !(2 > y[0] && y[0] > y[1] && y[1] > 1.98f) ||
           counts[0] < 1 || counts[1] - counts[0] != threads - 1 || counts[2] != counts[0];
}
