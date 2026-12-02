// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import com.lukuid.sdk.proto.LukuIDProto
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

// StatusResponse.battery_percent (11, optional): a number when a battery is detected
// (0 included), null when the device reports no battery.
class LukuCodecStatusBatteryTest {

    private fun decodeStatus(status: LukuIDProto.StatusResponse): Map<String, Any?> {
        val messages = mutableListOf<Map<String, Any?>>()
        val codec = LukuCodec(
            onMessage = { messages += it },
            onError = { throw AssertionError("Unexpected codec error", it) }
        )
        val payload = LukuIDProto.CommandResponse.newBuilder()
            .setAction("status")
            .setStatus(LukuIDProto.Status.STATUS_OK)
            .setSuccess(true)
            .setStatusResponse(status)
            .build()
            .toByteArray()
        codec.feed(frame(payload))
        assertEquals(1, messages.size)
        return messages.single()
    }

    @Test
    fun `decodes a detected battery charge including zero`() {
        val charged = decodeStatus(LukuIDProto.StatusResponse.newBuilder().setId("F80C8E67").setBatteryPercent(87).build())
        assertEquals(87, charged["battery_percent"])
        val empty = decodeStatus(LukuIDProto.StatusResponse.newBuilder().setId("F80C8E67").setBatteryPercent(0).build())
        assertEquals(0, empty["battery_percent"])
    }

    @Test
    fun `battery percent is null when the device reports no battery`() {
        val decoded = decodeStatus(LukuIDProto.StatusResponse.newBuilder().setId("F80C8E67").build())
        assertTrue(decoded.containsKey("battery_percent"))
        assertNull(decoded["battery_percent"])
    }

    private fun frame(payload: ByteArray): ByteArray {
        val magic = byteArrayOf(0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E)
        val framed = ByteArray(magic.size + 4 + payload.size + magic.size)
        System.arraycopy(magic, 0, framed, 0, magic.size)
        val length = payload.size
        framed[8] = (length and 0xFF).toByte()
        framed[9] = ((length ushr 8) and 0xFF).toByte()
        framed[10] = ((length ushr 16) and 0xFF).toByte()
        framed[11] = ((length ushr 24) and 0xFF).toByte()
        System.arraycopy(payload, 0, framed, 12, payload.size)
        System.arraycopy(magic, 0, framed, 12 + payload.size, magic.size)
        return framed
    }
}
