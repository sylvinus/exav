/* Freestanding Windows program the UPX PE fixtures are packed from. It only
   needs to have code with calls, data with a known string, and imports. */
#include <windows.h>

const char marker_data[] = "EXAV-UPX-PE-MARKER-DATA-0123456789";
const char marker_text[] = "EXAV-UPX-PE-MARKER-TEXT hello from the fixture";
static unsigned char table[3072];

/* Initialized, compressible data, so that the image is worth packing. */
#define SENTENCE "The quick brown fox jumps over the lazy dog while the packer looks on. "
#define TEN SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE
const char filler[] = TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN;

__attribute__((noinline)) static unsigned mix(unsigned h, const char *s) {
    while (*s) h = (h ^ (unsigned char)*s++) * 16777619u;
    return h;
}

__attribute__((noinline)) static unsigned fill(unsigned seed) {
    unsigned h = seed;
    for (int i = 0; i < (int)sizeof table; i++) {
        h = mix(h, i & 1 ? marker_data : marker_text);
        table[i] = (unsigned char)(h >> (i & 15));
    }
    return h;
}

__attribute__((noinline)) static int show(const char *text, const char *title) {
    return MessageBoxA(0, text, title, 0);
}

void start(void) {
    unsigned h = fill(2166136261u);
    show(marker_text, marker_data);
    ExitProcess((h ^ table[7] ^ (unsigned)filler[h % (sizeof filler - 1)]) & 1);
}
