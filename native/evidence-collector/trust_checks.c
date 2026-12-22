#include "trust_checks.h"
#include <errno.h>
#include <sys/acl.h>
#include <sys/stat.h>

int md_check_directory(int fd, uid_t owner) {
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != owner ||
        (st.st_mode & (S_IWGRP | S_IWOTH))) {
        errno = EPERM;
        return -1;
    }
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    if (!acl) return -1;
    acl_entry_t entry;
    int result = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
    int saved = errno;
    acl_free(acl);
    if (result == 0) return 0;
    errno = result == 1 ? EPERM : saved;
    return -1;
}
