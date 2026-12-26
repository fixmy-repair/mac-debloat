#ifndef MD_TRUSTED_CHILD_H
#define MD_TRUSTED_CHILD_H
#include <sys/types.h>
/* Both owners must originate in trusted policy. Caller must establish
 * parent provenance independently. Returns owned fd or -1. */
int md_open_trusted_child(int parent, const char *name,
                          uid_t parent_owner, uid_t child_owner);
#endif
