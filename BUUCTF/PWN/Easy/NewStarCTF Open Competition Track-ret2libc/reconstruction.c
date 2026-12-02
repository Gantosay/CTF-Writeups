#include <stdio.h>

void init(void)
{
    setvbuf(stderr, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin,  NULL, _IONBF, 0);
}

int main(void)
{
    char buffer[32];

    init();

    puts("Glad to meet you again!What u bring to me this time?");

    // Vulnerability:
    // buffer is 32 bytes, but fgets() can write up to
    // 95 input bytes plus its terminating NUL.
    fgets(buffer, 0x60, stdin);

    puts("Ok.See you!");

    return 0;
}