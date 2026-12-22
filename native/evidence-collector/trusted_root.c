#include "trusted_root.h"
#include "trusted_child.h"
#include "trust_checks.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>

int md_open_recovery_root(void) {
    static const char *const components[] = {
        "Library", "Application Support", "mac-debloat", "recovery"
    };
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (md_check_directory(fd, 0) < 0) {
        int error = errno;
        (void)close(fd);
        errno = error;
        return -1;
    }
    for (size_t i = 0; i < sizeof components / sizeof components[0]; ++i) {
        int next = md_open_trusted_child(fd, components[i], 0, 0);
        int error = errno;
        (void)close(fd);
        if (next < 0) {
            errno = error;
            return -1;
        }
        fd = next;
    }
    return fd;
}
