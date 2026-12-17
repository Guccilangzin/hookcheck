#include <stdint.h>

__declspec(dllexport) int TargetFuncClean(int x) {
    volatile int acc = x + 7;
    acc = (acc * 3) ^ 0x5A;
    return acc + 1;
}

__declspec(dllexport) int TargetFuncInline(int x) {
    volatile int acc = x + 13;
    acc = (acc * 5) ^ 0x3C;
    acc += (x << 2);
    return acc + 2;
}

__declspec(dllexport) int TargetFuncIat(int x) {
    volatile int acc = x + 29;
    acc = (acc * 7) ^ 0x1F;
    return acc + 3;
}
