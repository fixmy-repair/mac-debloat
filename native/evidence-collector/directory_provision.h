#ifndef MD_DIRECTORY_PROVISION_H
#define MD_DIRECTORY_PROVISION_H
#include <sys/types.h>
/* Experimental primitive: caller must establish parent provenance.
 * Never repairs existing objects. Returns owned descriptor or -1. */
int md_provision_child(int parent, const char *name, uid_t owner);
#endif
