#include "trusted_child.h"
#include "trust_checks.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int md_open_trusted_child(int parent, const char *name,
                          uid_t parent_owner, uid_t child_owner) {
    if (!name || !*name || strchr(name, '/') ||
        !strcmp(name, ".") || !strcmp(name, "..")) {
        errno = EINVAL;
        return -1;
    }
    if (md_check_directory(parent, parent_owner) < 0) return -1;
    struct stat before, opened, after;
    if (fstatat(parent, name, &before, AT_SYMLINK_NOFOLLOW) < 0) return -1;
    if (!S_ISDIR(before.st_mode) || before.st_uid != child_owner) {
        errno = EPERM;
        return -1;
    }
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    int error = 0;
    if (md_check_directory(fd, child_owner) < 0 ||
        md_check_directory(parent, parent_owner) < 0 ||
        fstat(fd, &opened) < 0 ||
        fstatat(parent, name, &after, AT_SYMLINK_NOFOLLOW) < 0) {
        error = errno;
    } else if (before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
               after.st_dev != opened.st_dev || after.st_ino != opened.st_ino ||
               after.st_mode != opened.st_mode || after.st_uid != opened.st_uid) {
        error = EAGAIN;
    }
    if (!error) return fd;
    (void)close(fd);
    errno = error;
    return -1;
}
