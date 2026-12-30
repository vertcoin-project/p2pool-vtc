#include <stdint.h>
extern void groestl(const char *input, char *output);
extern "C" void aur_groestl(const unsigned char *in, unsigned char *out) {
    groestl((const char*)in, (char*)out);
}
