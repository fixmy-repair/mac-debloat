#include "manifest_reader.h"
#include "directory_reader.h"
#include "trust_checks.h"
#include "trusted_child.h"
#include "trusted_root.h"
#include "directory_provision.h"
#include <sys/acl.h>
#include <membership.h>
#include <errno.h>
#include <assert.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void install_test_acl(int fd) {
    /* Construct a real Darwin ACE without relying on text parser syntax. */
    acl_t acl = acl_init(1);
    assert(acl != NULL);
    acl_entry_t entry;
    uuid_t principal;
    assert(mbr_uid_to_uuid(getuid(), principal) == 0);
    assert(acl_create_entry(&acl, &entry) == 0);
    assert(acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) == 0);
    assert(acl_set_qualifier(entry, principal) == 0);
    acl_permset_t permissions;
    assert(acl_get_permset(entry, &permissions) == 0);
    assert(acl_add_perm(permissions, ACL_LIST_DIRECTORY) == 0);
    assert(acl_set_permset(entry, permissions) == 0);
    assert(acl_set_fd_np(fd, acl, ACL_TYPE_EXTENDED) == 0);
    assert(acl_free(acl) == 0);
}

int main(void) {
    fprintf(stderr, "fixture: setup\n");
    char dir[] = "/tmp/md-manifest.XXXXXX";
    assert(mkdtemp(dir));
    int root = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(root >= 0);
    uint8_t *data = NULL;
    size_t length = 0;
    fprintf(stderr, "fixture: missing manifest\n");
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(data == NULL && length == 0);
    fprintf(stderr, "fixture: valid manifest\n");
    int fd = openat(root, "manifest.json", O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    assert(write(fd, "{}", 2) == 2);
    assert(md_check_regular_file(fd, getuid()) == 0);
    assert(md_check_regular_file(fd, 0) == -1);
    assert(fchmod(fd, 0660) == 0);
    assert(md_check_regular_file(fd, getuid()) == -1);
    assert(fchmod(fd, 0600) == 0);
    assert(close(fd) == 0);
    assert(md_read_manifest(root, getuid(), &data, &length) == 0);
    assert(length == 2 && memcmp(data, "{}", 2) == 0);
    free(data);
    assert(md_read_manifest(root, 0, &data, &length) == -1);
    assert(fchmodat(root, "manifest.json", 0660, 0) == 0);
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(fchmodat(root, "manifest.json", 0600, 0) == 0);
    fprintf(stderr, "fixture: hardlink\n");
    assert(linkat(root, "manifest.json", root, "extra", 0) == 0);
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(unlinkat(root, "extra", 0) == 0);
    fprintf(stderr, "fixture: oversized manifest\n");
    fd = openat(root, "manifest.json", O_WRONLY);
    assert(fd >= 0);
    assert(ftruncate(fd, 1024 * 1024 + 1) == 0);
    assert(close(fd) == 0);
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: manifest ACL rejection\n");
    fd = openat(root, "manifest.json", O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    assert(write(fd, "{}", 2) == 2);
    install_test_acl(fd);
    assert(close(fd) == 0);
    errno = 0;
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(errno == EPERM && data == NULL && length == 0);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: symlink\n");
    assert(symlinkat("/dev/null", root, "manifest.json") == 0);
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: FIFO\n");
    assert(mkfifoat(root, "manifest.json", 0600) == 0);
    assert(md_read_manifest(root, getuid(), &data, &length) == -1);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: directory validation\n");
    assert(md_open_backup(root, "../escape", getuid()) == -1);
    assert(md_open_backup(root, "coresuggestions-20261221-221548/", getuid()) == -1);
    assert(mkdirat(root, "coresuggestions-20261221-221548", 0700) == 0);
    assert(md_open_backup(root, "coresuggestions-20261221-221548", getuid()) == -1);
    assert(unlinkat(root, "coresuggestions-20261221-221548", AT_REMOVEDIR) == 0);
    fprintf(stderr, "fixture: trusted child traversal\n");
    assert(mkdirat(root, "child", 0700) == 0);
    int child = md_open_trusted_child(root, "child", getuid(), getuid());
    assert(child >= 0);
    assert(close(child) == 0);
    assert(md_open_trusted_child(root, "child", getuid(), 0) == -1);
    assert(md_open_trusted_child(root, "child", 0, getuid()) == -1);
    assert(md_open_trusted_child(root, "..", getuid(), getuid()) == -1);
    assert(md_open_trusted_child(root, "child/", getuid(), getuid()) == -1);
    assert(md_open_trusted_child(root, "/tmp", getuid(), getuid()) == -1);
    assert(md_open_trusted_child(root, "", getuid(), getuid()) == -1);
    assert(symlinkat("child", root, "alias") == 0);
    assert(md_open_trusted_child(root, "alias", getuid(), getuid()) == -1);
    assert(unlinkat(root, "alias", 0) == 0);
    assert(fchmodat(root, "child", 0770, 0) == 0);
    assert(md_open_trusted_child(root, "child", getuid(), getuid()) == -1);
    assert(unlinkat(root, "child", AT_REMOVEDIR) == 0);
    fprintf(stderr, "fixture: multi-component trust\n");
    assert(mkdirat(root, "first", 0700) == 0);
    int first = md_open_trusted_child(root, "first", getuid(), getuid());
    assert(first >= 0);
    assert(md_open_trusted_child(first, "missing", getuid(), getuid()) == -1);
    assert(mkdirat(first, "second", 0700) == 0);
    int second = md_open_trusted_child(first, "second", getuid(), getuid());
    assert(second >= 0);
    install_test_acl(second);
    assert(close(second) == 0);
    assert(md_open_trusted_child(first, "second", getuid(), getuid()) == -1);
    assert(unlinkat(first, "second", AT_REMOVEDIR) == 0);
    assert(symlinkat(".", first, "second") == 0);
    assert(md_open_trusted_child(first, "second", getuid(), getuid()) == -1);
    assert(unlinkat(first, "second", 0) == 0);
    assert(fchmod(first, 0770) == 0);
    assert(md_open_trusted_child(root, "first", getuid(), getuid()) == -1);
    assert(close(first) == 0);
    assert(unlinkat(root, "first", AT_REMOVEDIR) == 0);
    fprintf(stderr, "fixture: fixed root read-only probe\n");
    assert(md_classify_root_error(0) == MD_ROOT_OK);
    assert(md_classify_root_error(ENOENT) == MD_ROOT_MISSING);
    assert(md_classify_root_error(EPERM) == MD_ROOT_REJECTED);
    assert(md_classify_root_error(ELOOP) == MD_ROOT_REJECTED);
    assert(md_classify_root_error(ENOTDIR) == MD_ROOT_REJECTED);
    assert(md_classify_root_error(EACCES) == MD_ROOT_ACCESS_DENIED);
    assert(md_classify_root_error(EAGAIN) == MD_ROOT_CHANGED);
    assert(md_classify_root_error(EIO) == MD_ROOT_IO_ERROR);
    struct md_root_diagnostic diagnostic;
    int recovery = md_open_recovery_root(&diagnostic);
    if (recovery >= 0) {
        assert(diagnostic.status == MD_ROOT_OK && diagnostic.component == NULL && diagnostic.error == 0);
        assert(md_check_directory(recovery, 0) == 0);
        assert(close(recovery) == 0);
        fprintf(stderr, "fixed recovery root accepted\n");
    } else {
        assert(diagnostic.error == errno && diagnostic.component != NULL);
        assert(diagnostic.status == md_classify_root_error(errno));
        fprintf(stderr, "fixed recovery root unavailable at %s: %s (errno=%d, status=%d)\n",
                diagnostic.component, strerror(diagnostic.error), diagnostic.error, (int)diagnostic.status);
    }
    fprintf(stderr, "fixture: synthetic provisioning\n");
    mode_t old_mask = umask(077);
    int provisioned = md_provision_child(root, "provisioned", getuid());
    assert(provisioned >= 0);
    assert(close(provisioned) == 0);
    provisioned = md_provision_child(root, "provisioned", getuid());
    assert(provisioned >= 0);
    assert(fchmod(provisioned, 0755) == 0);
    assert(close(provisioned) == 0);
    assert(md_provision_child(root, "provisioned", getuid()) == -1);
    assert(md_provision_child(root, "../escape", getuid()) == -1);
    assert(md_provision_child(root, "forbidden", 0) == -1);
    assert(symlinkat("provisioned", root, "alias") == 0);
    assert(md_provision_child(root, "alias", getuid()) == -1);
    assert(unlinkat(root, "alias", 0) == 0);
    assert(unlinkat(root, "provisioned", AT_REMOVEDIR) == 0);
    umask(old_mask);
    fprintf(stderr, "fixture: directory trust\n");
    assert(md_check_regular_file(root, getuid()) == -1);
    if (md_check_directory(root, getuid()) != 0) {
        perror("directory trust: expected ACL-free fixture");
        abort();
    }
    assert(md_check_directory(root, 0) == -1);
    assert(fchmod(root, 0770) == 0);
    assert(md_check_directory(root, getuid()) == -1);
    assert(fchmod(root, 0700) == 0);
    install_test_acl(root);
    errno = 0;
    assert(md_check_directory(root, getuid()) == -1);
    assert(errno == EPERM);
    assert(close(root) == 0);
    assert(rmdir(dir) == 0);
    return 0;
}
