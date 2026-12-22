#include "manifest_reader.h"
#include "trust_checks.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define LIMIT (1024u * 1024u)

static int same(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
        a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
        a->st_size == b->st_size &&
        a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec &&
        a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
        a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
        a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
}

int md_read_manifest(int directory_fd, uid_t expected_owner, uint8_t **output, size_t *length) {
    if (!output || !length) { errno = EINVAL; return -1; }
    *output = NULL;
    *length = 0;
    struct stat before, after, named;
    struct stat candidate;
    if (fstatat(directory_fd, "manifest.json", &candidate, AT_SYMLINK_NOFOLLOW) < 0)
        return -1;
    if (candidate.st_uid != expected_owner || !S_ISREG(candidate.st_mode) || candidate.st_nlink != 1 ||
        candidate.st_size < 0 || candidate.st_size > LIMIT) {
        errno = EINVAL; return -1;
    }
    int fd = openat(directory_fd, "manifest.json",
                    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    uint8_t *data = NULL;
    int error = 0;
    if (fstat(fd, &before) < 0) { error = errno; goto fail; }
    if (!same(&candidate, &before) || !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
        before.st_size < 0 || before.st_size > LIMIT) {
        error = EINVAL; goto fail;
    }
    if (md_check_regular_file(fd, expected_owner) < 0) {
        error = errno; goto fail;
    }
    data = malloc(LIMIT + 1u);
    if (!data) { error = ENOMEM; goto fail; }
    size_t used = 0;
    while (used < LIMIT + 1u) {
        ssize_t n = read(fd, data + used, LIMIT + 1u - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { error = errno; goto fail; }
        if (n == 0) break;
        used += (size_t)n;
    }
    if (used > LIMIT || used != (size_t)before.st_size) {
        error = EINVAL; goto fail;
    }
    if (md_check_regular_file(fd, expected_owner) < 0) {
        error = errno; goto fail;
    }
    if (fstat(fd, &after) < 0 ||
        fstatat(directory_fd, "manifest.json", &named, AT_SYMLINK_NOFOLLOW) < 0) {
        error = errno; goto fail;
    }
    if (!same(&before, &after) || !same(&after, &named)) {
        error = EAGAIN; goto fail;
    }
    if (close(fd) < 0) { error = errno; free(data); errno = error; return -1; }
    *output = data;
    *length = used;
    return 0;
fail:
    free(data);
    (void)close(fd);
    errno = error;
    return -1;
}
