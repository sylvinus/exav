/* Freestanding AArch64 Linux program the UPX ELF fixtures are packed from:
   many calls and branches, so the packer's branch filter has work to do. */
#define F(n) \
    __attribute__((noinline)) static long f##n(long x) { return x * (n + 3) + (x >> (n % 7)); }
#define F10(n) F(n##0) F(n##1) F(n##2) F(n##3) F(n##4) F(n##5) F(n##6) F(n##7) F(n##8) F(n##9)
F10(1) F10(2) F10(3) F10(4) F10(5) F10(6) F10(7) F10(8) F10(9)

#define C(n) x = f##n(x);
#define C10(n) C(n##0) C(n##1) C(n##2) C(n##3) C(n##4) C(n##5) C(n##6) C(n##7) C(n##8) C(n##9)

const char marker[] = "EXAV-UPX-ARM64-MARKER";

/* Initialized, compressible data, so that the image is worth packing. */
#define SENTENCE "The quick brown fox jumps over the lazy dog while the packer looks on. "
#define TEN SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE SENTENCE
const char filler[] = TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN;

void _start(void) {
    long x = marker[3] + filler[(unsigned)marker[5]];
    C10(1) C10(2) C10(3) C10(4) C10(5) C10(6) C10(7) C10(8) C10(9)
    register long code __asm__("x0") = x & 1;
    register long nr __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(code), "r"(nr));
    for (;;) {
    }
}
