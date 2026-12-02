/* asm/bmc_crc32c.h -- Self-contained Castagnoli CRC32C (0x82F63B78) for
 * chainstate manifest, LSM run, and undo-block integrity verification. */
#ifndef BMC_CRC32C_H
#define BMC_CRC32C_H

#include <stddef.h>
#include <stdint.h>

static inline uint32_t bmc_crc32c_update(uint32_t crc, const void* data, size_t len){
    const uint8_t* p = (const uint8_t*)data;
    crc = ~crc;
    for (size_t i = 0; i < len; i++){
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++){
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1u));
            crc = (crc >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return ~crc;
}

static inline uint32_t bmc_crc32c(const void* data, size_t len){
    return bmc_crc32c_update(0u, data, len);
}

#endif /* BMC_CRC32C_H */
