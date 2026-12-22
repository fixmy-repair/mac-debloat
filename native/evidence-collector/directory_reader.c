#include "directory_reader.h"
#include "trust_checks.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int allowed(const char *name) {
    if (!name) return 0;
    const char *prefixes[] = {"coresuggestions-", "photos-curated-music-"};
    for (size_t i = 0; i < sizeof(prefixes)/sizeof(prefixes[0]); ++i) {
        size_t n = strlen(prefixes[i]);
        if (strncmp(name, prefixes[i], n) != 0) continue;
        const char *stamp = name + n;
        if (strlen(stamp) != 15) return 0;
        for (size_t j = 0; j < 15; ++j) {
            if (j == 8 ? stamp[j] != '-' :
                (stamp[j] < '0' || stamp[j] > '9')) return 0;
        }
        return 1;
    }
    return 0;
}

int md_open_backup(int recovery_fd, const char *name) {
    if (!allowed(name)) { errno = EINVAL; return -1; }
    int fd = openat(recovery_fd, name,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat opened, named;
    int error;
    if (fstat(fd, &opened) < 0 ||
        fstatat(recovery_fd, name, &named, AT_SYMLINK_NOFOLLOW) < 0) {
        error = errno;
    } else if (!S_ISDIR(opened.st_mode) || opened.st_uid != 0 ||
               (opened.st_mode & 0777) != 0700 ||
               opened.st_dev != named.st_dev || opened.st_ino != named.st_ino ||
               opened.st_mode != named.st_mode || opened.st_uid != named.st_uid) {
        error = EPERM;
    } else if (md_check_directory(fd, 0) < 0) {
        error = errno;
    } else {
        return fd;
    }
    (void)close(fd);
    errno = error;
    return -1;
}
