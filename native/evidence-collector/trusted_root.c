#include "trusted_root.h"
#include "trusted_child.h"
#include "trust_checks.h"
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>

enum md_root_status md_classify_root_error(int error) {
    switch (error) {
        case 0: return MD_ROOT_OK;
        case ENOENT: return MD_ROOT_MISSING;
        case EPERM: case ENOTDIR: case ELOOP: return MD_ROOT_REJECTED;
        case EACCES: return MD_ROOT_ACCESS_DENIED;
        case EAGAIN: return MD_ROOT_CHANGED;
        default: return MD_ROOT_IO_ERROR;
    }
}

static int failure(struct md_root_diagnostic *d, const char *component, int error) {
    if (d) *d = (struct md_root_diagnostic){component, md_classify_root_error(error), error};
    errno = error;
    return -1;
}

int md_open_recovery_root(struct md_root_diagnostic *diagnostic) {
    if (diagnostic) *diagnostic = (struct md_root_diagnostic){NULL, MD_ROOT_OK, 0};
    static const char *const components[] = {
        "Library", "Application Support", "mac-debloat", "recovery"
    };
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return failure(diagnostic, "/", errno);
    if (md_check_directory(fd, 0) < 0) {
        int error = errno;
        (void)close(fd);
        return failure(diagnostic, "/", error);
    }
    for (size_t i = 0; i < sizeof components / sizeof components[0]; ++i) {
        int next = md_open_trusted_child(fd, components[i], 0, 0);
        int error = errno;
        (void)close(fd);
        if (next < 0) {
            return failure(diagnostic, components[i], error);
        }
        fd = next;
    }
    return fd;
}
