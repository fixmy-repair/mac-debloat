#include "manifest_reader.h"
#include "directory_reader.h"
#include "trust_checks.h"
#include <sys/acl.h>
#include <assert.h>
#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    fprintf(stderr, "fixture: setup\n");
    char dir[] = "/tmp/md-manifest.XXXXXX";
    assert(mkdtemp(dir));
    int root = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(root >= 0);
    uint8_t *data = NULL;
    size_t length = 0;
    fprintf(stderr, "fixture: missing manifest\n");
    assert(md_read_manifest(root, &data, &length) == -1);
    assert(data == NULL && length == 0);
    fprintf(stderr, "fixture: valid manifest\n");
    int fd = openat(root, "manifest.json", O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    assert(write(fd, "{}", 2) == 2);
    assert(close(fd) == 0);
    assert(md_read_manifest(root, &data, &length) == 0);
    assert(length == 2 && memcmp(data, "{}", 2) == 0);
    free(data);
    fprintf(stderr, "fixture: hardlink\n");
    assert(linkat(root, "manifest.json", root, "extra", 0) == 0);
    assert(md_read_manifest(root, &data, &length) == -1);
    assert(unlinkat(root, "extra", 0) == 0);
    fprintf(stderr, "fixture: oversized manifest\n");
    fd = openat(root, "manifest.json", O_WRONLY);
    assert(fd >= 0);
    assert(ftruncate(fd, 1024 * 1024 + 1) == 0);
    assert(close(fd) == 0);
    assert(md_read_manifest(root, &data, &length) == -1);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: symlink\n");
    assert(symlinkat("/dev/null", root, "manifest.json") == 0);
    assert(md_read_manifest(root, &data, &length) == -1);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: FIFO\n");
    assert(mkfifoat(root, "manifest.json", 0600) == 0);
    assert(md_read_manifest(root, &data, &length) == -1);
    assert(unlinkat(root, "manifest.json", 0) == 0);
    fprintf(stderr, "fixture: directory validation\n");
    assert(md_open_backup(root, "../escape") == -1);
    assert(md_open_backup(root, "coresuggestions-20261221-221548/") == -1);
    fprintf(stderr, "fixture: directory trust\n");
    if (md_check_directory(root, getuid()) != 0) {
        perror("directory trust: expected ACL-free fixture");
        abort();
    }
    assert(md_check_directory(root, 0) == -1);
    assert(fchmod(root, 0770) == 0);
    assert(md_check_directory(root, getuid()) == -1);
    assert(fchmod(root, 0700) == 0);
    acl_t acl = acl_from_text("!#acl 1\ngroup:everyone:allow:list\n");
    assert(acl != NULL);
    assert(acl_set_fd_np(root, acl, ACL_TYPE_EXTENDED) == 0);
    assert(acl_free(acl) == 0);
    assert(md_check_directory(root, getuid()) == -1);
    assert(close(root) == 0);
    assert(rmdir(dir) == 0);
    return 0;
}
