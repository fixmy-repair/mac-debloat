#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <string.h>

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || getuid() == 0 || geteuid() == 0) {
        fputs("Requires an ordinary user and no arguments\n", stderr);
        return 1;
    }
    char build[128] = {0};
    size_t size = sizeof build;
    if (sysctlbyname("kern.osversion", build, &size, NULL, 0) != 0 ||
        size == 0 || size > sizeof build || build[size - 1] != '\0' ||
        strcmp(build, "26B118") != 0) {
        fputs("Unsupported or unreadable macOS build\n", stderr);
        return 2;
    }
    void *handle = dlopen("/System/Library/PrivateFrameworks/CacheDelete.framework/CacheDelete",
                          RTLD_LOCAL | RTLD_NOW);
    int query = handle && dlsym(handle, "CacheDeleteCopyItemizedPurgeableSpaceWithInfo") != NULL;
    int purge = handle && dlsym(handle, "CacheDeletePurgeSpaceWithInfoSync") != NULL;
    printf("{\"schemaVersion\":1,\"build\":\"26B118\",\"frameworkLoaded\":%s,"
           "\"querySymbolPresent\":%s,\"purgeSymbolPresent\":%s,"
           "\"abiVerified\":false,\"executionAuthorized\":false}\n",
           handle ? "true" : "false", query ? "true" : "false", purge ? "true" : "false");
    if (handle) dlclose(handle);
    return query && purge ? 0 : 2;
}
