/* Benchmark corpus (C). A line ending in a VULN marker comment must be reported with that rule on that line. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int overflow(int argc, char **argv) {
    char name[32];
    strcpy(name, argv[1]); // VULN: memory
    return 0;
}

int safe_copy(int argc, char **argv) {
    char name[32];
    snprintf(name, sizeof name, "%s", argv[1]);
    strcpy(name, "constant");
    return 0;
}

int cmd(int argc, char **argv) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", argv[1]);
    system(cmd); // VULN: cmd
    return 0;
}

int fmt(int argc, char **argv) {
    printf(argv[1]); // VULN: fmtstr
    printf("%s\n", argv[1]);
    return 0;
}

int reader(void) {
    char line[64];
    gets(line); // VULN: memory
    fgets(line, sizeof line, stdin);
    return 0;
}

int tmp(void) {
    char *p = tmpnam(NULL); // VULN: tmp
    return p != NULL;
}

int hash(const unsigned char *d, size_t n, unsigned char *out) {
    MD5(d, n, out); // VULN: hash
    return 0;
}
