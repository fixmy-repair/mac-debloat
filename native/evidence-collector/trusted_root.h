#ifndef MD_TRUSTED_ROOT_H
#define MD_TRUSTED_ROOT_H
/* Fixed policy path only; no caller-controlled path or descriptor.
 * Returns an owned descriptor or -1. Does not authorize privileged reads. */
enum md_root_status {
    MD_ROOT_OK, MD_ROOT_MISSING, MD_ROOT_REJECTED,
    MD_ROOT_ACCESS_DENIED, MD_ROOT_CHANGED, MD_ROOT_IO_ERROR
};
struct md_root_diagnostic {
    const char *component; /* static policy string, or NULL on success */
    enum md_root_status status;
    int error;
};
enum md_root_status md_classify_root_error(int error);
int md_open_recovery_root(struct md_root_diagnostic *diagnostic);
#endif
