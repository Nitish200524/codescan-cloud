#include <stdio.h>
#include <string.h>

void process_input(char *input) {

    char buffer[16];

    strcpy(buffer, input);  // VULN: memory

    printf("Received: %s\n", buffer);
}

int main() {

    char input[256];

    fgets(input, sizeof(input), stdin);

    process_input(input);

    return 0;
}
