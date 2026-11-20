// Upstream regression probe: non-root guest (uid 1000) attempts to
// create/remove entries at / on the overlay root.
// microsoft/litebox resolver.rs can_change_entries_in_dir returns true
// for None permission metadata — if / has no permission metadata, the
// guest can write to the root directory.
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
int main() {
    int rc = 0;
    // Try to create a file at /
    int fd = open("/pwned", O_CREAT|O_WRONLY, 0644);
    if (fd >= 0) {
        printf("CREATE-AT-ROOT: succeeded (fd=%d)\n", fd);
        write(fd, "x", 1);
        close(fd);
        rc = 1;
    } else {
        printf("CREATE-AT-ROOT: denied\n");
    }
    // Try to mkdir at /
    if (mkdir("/pwned_dir", 0755) == 0) {
        printf("MKDIR-AT-ROOT: succeeded\n");
        rmdir("/pwned_dir");
        rc = 1;
    } else {
        printf("MKDIR-AT-ROOT: denied\n");
    }
    // Cleanup
    unlink("/pwned");
    printf("RESULT: %s\n", rc ? "GAP-REACHABLE" : "NOT-REACHABLE");
    return rc ? 42 : 0;
}
