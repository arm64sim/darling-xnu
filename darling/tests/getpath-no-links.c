// F_GETPATH and statfs's mount point name no symbolic link in a simulator process, as on macOS. x86Sim links the host's
// top-level directories into a phone's prefix (/srv -> /Volumes/SystemRoot/srv): a file below one was reported as
// /srv/..., through the link, and a disk mounted at /data as mounted on the link "/data" (lsd never found its volume,
// x86sim#630).
// Run it in a phone: x86sim ctl simctl spawn. Arguments: host files or directories to ask about besides its own.
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int linked(const char* what, const char* path)
{
    char part[PATH_MAX];
    struct stat st;
    for (const char* p = path + 1; path[1] != 0; p++) {
        if (*p != '/' && *p != 0)
            continue;
        snprintf(part, sizeof(part), "%.*s", (int)(p - path), path);
        if (lstat(part, &st) != 0 || S_ISLNK(st.st_mode)) {
            fprintf(stderr, "FAIL %s %s: %s is %s\n", what, path, part, S_ISLNK(st.st_mode) ? "a link" : "missing");
            return 1;
        }
        if (*p == 0)
            break;
    }
    printf("ok   %s %s\n", what, path);
    return 0;
}

int main(int argc, char** argv)
{
    int bad = 0;
    for (int i = 0; i < argc; i++) {
        char path[PATH_MAX];
        struct statfs fs;
        int fd = open(argv[i], O_RDONLY);
        if (fd < 0 || fcntl(fd, F_GETPATH, path) != 0 || fstatfs(fd, &fs) != 0) {
            perror(argv[i]);
            return 1;
        }
        bad += linked("F_GETPATH", path) + linked("mount point", fs.f_mntonname);
        close(fd);
    }
    return bad != 0;
}
