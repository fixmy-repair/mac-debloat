#ifndef MAC_DEBLOAT_DIRECTORY_READER_H
#define MAC_DEBLOAT_DIRECTORY_READER_H
/* Opens a root-owned backup directory relative to an already trusted
 * recovery root descriptor. Caller closes returned descriptor.
 * This is not a caller authentication or root establishment API. */
int md_open_backup(int recovery_fd, const char *name);
#endif
