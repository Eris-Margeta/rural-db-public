#include "rural_grove.h"
int main(void) {
    return (rural_grove_abi_version() >= 0x00010005u && (rural_grove_abi_version() >> 16) == 1u) ? 0 : 1;
}
