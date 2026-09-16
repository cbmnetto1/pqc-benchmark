#include <stdio.h>
#include <openssl/opensslv.h>

int main() {
    printf("OpenSSL version: %s\n", OPENSSL_VERSION_TEXT);
    return 0;
}