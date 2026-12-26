#include "directory_reader.h"
#include "trusted_child.h"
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

int md_open_backup(int recovery_fd, const char *name, uid_t recovery_owner) {
    if (!allowed(name)) { errno = EINVAL; return -1; }
    int fd = md_open_trusted_child(recovery_fd, name, recovery_owner, 0);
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
