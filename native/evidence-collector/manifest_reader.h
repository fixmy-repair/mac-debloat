#ifndef MAC_DEBLOAT_MANIFEST_READER_H
#define MAC_DEBLOAT_MANIFEST_READER_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
/* Caller owns the directory descriptor and frees successful output.
 * Returns zero on success, otherwise -1 with errno. No writes to disk.
 * This primitive does not authorize privileged access or validate JSON. */
int md_read_manifest(int directory_fd, uid_t expected_owner, uint8_t **output, size_t *length);
#endif
