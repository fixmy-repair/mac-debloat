#include "directory_provision.h"
#include "trusted_child.h"
#include "trust_checks.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int md_provision_child(int parent, const char *name, uid_t owner) {
    if (!name || !*name || strchr(name, '/') ||
        !strcmp(name, ".") || !strcmp(name, "..")) {
        errno = EINVAL;
        return -1;
    }
    if (geteuid() != owner) { errno = EPERM; return -1; }
    if (md_check_directory(parent, owner) < 0) return -1;
    if (mkdirat(parent, name, 0700) < 0 && errno != EEXIST) return -1;
    int fd = md_open_trusted_child(parent, name, owner, owner);
    if (fd < 0) return -1;
    struct stat st;
    int error = 0;
    if (fstat(fd, &st) < 0) error = errno;
    else if ((st.st_mode & 07777) != 0700) error = EPERM;
    if (!error) return fd;
    (void)close(fd);
    errno = error;
    return -1;
}
