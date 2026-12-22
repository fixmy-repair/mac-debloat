#ifndef MD_TRUST_CHECKS_H
#define MD_TRUST_CHECKS_H
#include <sys/types.h>
/* Checks a directory descriptor only; does not establish ancestor trust.
 * Rejects any extended ACL, unexpected owner, or group/other write access. */
int md_check_directory(int fd, uid_t owner);
/* Same conservative policy for a single-link regular file. */
int md_check_regular_file(int fd, uid_t owner);
#endif
