#include "trust_checks.h"
#include <errno.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/fcntl.h>

int md_check_directory(int fd, uid_t owner) {
    struct stat st;
    filesec_t security = filesec_init();
    if (!security) return -1;
    int error = 0;
    int present = 0;
    if (fstatx_np(fd, &st, security) < 0) {
        error = errno;
    } else if (!S_ISDIR(st.st_mode) || st.st_uid != owner ||
               (st.st_mode & (S_IWGRP | S_IWOTH))) {
        error = EPERM;
    } else if (filesec_query_property(security, FILESEC_ACL, &present) < 0) {
        error = errno;
    } else if (present) {
        /* Conservatively reject any recorded ACL, even an empty one. */
        error = EPERM;
    }
    filesec_free(security);
    if (error) { errno = error; return -1; }
    return 0;
}
