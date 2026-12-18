#include <stdio.h>
#include <string.h>

void greet(const char *name) {
    char msg[32];
    sprintf(msg, "Hello, %s", name);  // VULN: memory
    puts(msg);
}

int main(int argc, char **argv) {
    char name[128];
    scanf("%127s", name);
    greet(name);
    return 0;
}
