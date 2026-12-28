// proc_pidpath() and csops(CS_OPS_STATUS) of the calling process, whose path libsystem_kernel asks darlingserver for
// only once: the same answer every time, in a forked child too, and not for another process.
// Run it as a child of something else (a shell): the last check compares it with its parent.
#include <libgen.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int proc_pidpath(int pid, void* buffer, uint32_t size);
extern int csops(pid_t pid, unsigned int ops, void* address, size_t size);

static int same(const char* expected, uint32_t expected_status)
{
    for (int i = 0; i < 2; i++) {
        char path[4096] = "";
        uint32_t status = 0;
        if (proc_pidpath(getpid(), path, sizeof(path)) != (int)strlen(expected) || strcmp(path, expected) != 0 ||
                csops(getpid(), 0, &status, sizeof(status)) != 0 || status != expected_status) {
            fprintf(stderr, "have %s (0x%x), expected %s (0x%x)\n", path, status, expected, expected_status);
            return 0;
        }
    }
    return 1;
}

int main(int argc, char** argv)
{
    char own[4096] = "", name[4096], parent[4096] = "";
    uint32_t status = 0;
    proc_pidpath(getpid(), own, sizeof(own));
    csops(getpid(), 0, &status, sizeof(status));
    strlcpy(name, own, sizeof(name));
    int named = strcmp(basename(name), basename(argv[0])) == 0;
    int again = same(own, status);
    pid_t child = fork();
    if (child == 0)
        _exit(!same(own, status));
    int forked = -1;
    waitpid(child, &forked, 0);
    int other = proc_pidpath(getppid(), parent, sizeof(parent)) > 0 && strcmp(parent, own) != 0;
    printf("path=%s named=%d again=%d forked=%d other=%d\n", own, named, again, forked, other);
    return !named || !again || forked != 0 || !other;
}
