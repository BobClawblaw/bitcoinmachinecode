/* bmc_ctgrind.h -- Valgrind ctgrind public-output declassification helper.
 *
 * Compiles to a no-op in all production builds. Only when compiled with
 * -DBMC_CTGRIND (by fuzz/Makefile's ctgrind_custody harness), marks explicitly
 * public values (1-bit key-range/rejection status booleans and public
 * signatures/pubkeys entering mandatory verify-after-sign) as defined for
 * Valgrind memcheck, following libsecp256k1's SECP256K1_VALGRIND_DECLASSIFY
 * discipline. Never apply this to secret keys, nonces, or intermediate secret
 * shares.
 */
#ifndef BMC_CTGRIND_H
#define BMC_CTGRIND_H

#if defined(BMC_CTGRIND) && defined(__linux__)
#include <valgrind/memcheck.h>
#define BMC_CT_DECLASSIFY(ptr, len) ((void)VALGRIND_MAKE_MEM_DEFINED((ptr), (len)))
#else
#define BMC_CT_DECLASSIFY(ptr, len) ((void)0)
#endif

#endif
