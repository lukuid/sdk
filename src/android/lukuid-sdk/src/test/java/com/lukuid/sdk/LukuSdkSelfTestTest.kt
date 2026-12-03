// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import org.junit.Assert.assertTrue
import org.junit.Test

class LukuSdkSelfTestTest {
    @Test
    fun includesRealMlDsa65OperationsOnly() {
        // ML-DSA-65 is the only LukuID signature algorithm; P-256 and Ed25519 are no longer self-tested.
        val results = LukuSdk.selfTest()
        assertTrue(results.any { it.alg == "ML-DSA-65" && it.operation == "SIGN" && it.passed })
        assertTrue(results.any { it.alg == "ML-DSA-65" && it.operation == "VERIFY" && it.passed })
        assertTrue(results.any { it.alg == "ML-DSA-65" && it.operation == "REJECT" && it.passed })
        assertTrue(results.none { it.alg == "P256" || it.alg == "Ed25519" })
    }
}
