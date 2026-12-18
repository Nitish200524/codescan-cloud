#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[32];
    char cmd[128];
    strcpy(name, argv[1]);
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", argv[1]);
    system(cmd);
    printf(argv[2]);
    char line[64];
    gets(line);
    return 0;
}
