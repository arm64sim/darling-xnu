// What a process learns about others and itself, which libsystem_kernel reads from the table darlingserver shares with
// every process: the path follows an exec at once and is never a mix of two, a process that is gone has none, and
// forked children have their parent's.
// Usage: process-facts (copies itself to two names in $TMPDIR, or /tmp)
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static int copy_file(const char* from, const char* to)
{
    char buffer[65536];
    ssize_t n;
    int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    while (in >= 0 && out >= 0 && (n = read(in, buffer, sizeof(buffer))) > 0)
        if (write(out, buffer, n) != n)
            return 0;
    close(in);
    return out >= 0 && close(out) == 0;
}

static const char* name_of(const char* path)
{
    const char* slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

int main(int argc, char** argv)
{
    char own[PROC_PIDPATHINFO_MAXSIZE] = "", path[PROC_PIDPATHINFO_MAXSIZE];
    CHECK(proc_pidpath(getpid(), own, sizeof(own)) > 0, "own path: errno %d", errno);

    if (argc == 5 && strcmp(argv[1], "hop") == 0) { // hop COUNT THIS OTHER: exec the other copy, COUNT times
        if (strcmp(name_of(own), name_of(argv[3])) != 0)
            return 1;
        if (atoi(argv[2]) == 0)
            return failures != 0;
        char left[16];
        snprintf(left, sizeof(left), "%d", atoi(argv[2]) - 1);
        execv(argv[4], (char*[]){ argv[4], "hop", left, argv[4], argv[3], NULL });
        return 1;
    }

    const char* tmp = getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp";
    char a[1024], b[1024];
    snprintf(a, sizeof(a), "%s/process-facts-a.%d", tmp, getpid());
    snprintf(b, sizeof(b), "%s/process-facts-second.%d", tmp, getpid());
    CHECK(copy_file(own, a) && copy_file(own, b), "copy %s", own);

    // the same pid, another program each time
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        execv(a, (char*[]){ a, "hop", "12", a, b, NULL });
        _exit(1);
    }
    int status = -1, seen_a = 0, seen_b = 0, seen_own = 0, looks = 0;
    while (waitpid(child, &status, WNOHANG) == 0) {
        if (proc_pidpath(child, path, sizeof(path)) <= 0)
            continue;
        looks++;
        if (strcmp(name_of(path), name_of(a)) == 0)
            seen_a++;
        else if (strcmp(name_of(path), name_of(b)) == 0)
            seen_b++;
        else if (strcmp(path, own) == 0)
            seen_own++;
        else
            CHECK(0, "path of the child: %s", path);
    }
    CHECK(status == 0, "child status 0x%x: a program had another one's path", status);
    CHECK(seen_a && seen_b, "saw a %d times, b %d times", seen_a, seen_b);
    CHECK(proc_pidpath(child, path, sizeof(path)) <= 0 && errno == ESRCH, "a dead process: %s, errno %d", path, errno);

    // many processes, more than one set of the table holds
    for (int round = 0; round < 3; round++) {
        pid_t pids[40];
        int hold[2];
        char byte;
        if (pipe(hold) != 0)
            return 2;
        for (int i = 0; i < 40; i++) {
            pids[i] = fork();
            if (pids[i] == 0) {
                int ok = proc_pidpath(getpid(), path, sizeof(path)) > 0 && strcmp(path, own) == 0 &&
                    proc_pidpath(getppid(), path, sizeof(path)) > 0 && strcmp(path, own) == 0;
                close(hold[1]);
                read(hold[0], &byte, 1);
                _exit(!ok);
            }
        }
        for (int i = 0; i < 40; i++) {
            struct proc_bsdshortinfo info = {0};
            CHECK(proc_pidpath(pids[i], path, sizeof(path)) > 0 && strcmp(path, own) == 0, "path of forked child %d", i);
            CHECK(proc_pidinfo(pids[i], PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) == sizeof(info) &&
                info.pbsi_uid == getuid() && info.pbsi_gid == getgid() && (info.pbsi_flags & PROC_FLAG_LP64),
                "facts of forked child %d: uid %u gid %u flags 0x%x", i, info.pbsi_uid, info.pbsi_gid, info.pbsi_flags);
        }
        close(hold[0]);
        close(hold[1]);
        for (int i = 0; i < 40; i++) {
            CHECK(waitpid(pids[i], &status, 0) == pids[i] && status == 0, "forked child %d: status 0x%x", i, status);
            CHECK(proc_pidpath(pids[i], path, sizeof(path)) <= 0, "forked child %d is gone but has a path", i);
        }
    }
    unlink(a);
    unlink(b);
    printf("%s, %d failures (a %d, b %d, before the first exec %d, looks %d)\n", failures ? "FAILED" : "passed", failures, seen_a, seen_b, seen_own, looks);
    return failures != 0;
}
