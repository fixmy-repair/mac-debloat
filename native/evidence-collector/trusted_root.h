#ifndef MD_TRUSTED_ROOT_H
#define MD_TRUSTED_ROOT_H
/* Fixed policy path only; no caller-controlled path or descriptor.
 * Returns an owned descriptor or -1. Does not authorize privileged reads. */
int md_open_recovery_root(void);
#endif
