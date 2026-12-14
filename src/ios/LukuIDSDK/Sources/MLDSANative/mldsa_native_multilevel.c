/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * LukuID: one compilation unit holding ML-DSA-65 and ML-DSA-87 (the Signature Algorithm
 * Registry levels). The vendored single-CU build is included once per level; the first
 * inclusion also builds the level-independent code, and keeps the level-independent
 * headers defined for the next one (upstream monolithic_build_multilevel pattern).
 */

#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_NO_SHARED
