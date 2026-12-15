package io.tornnote.sdk

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.Structure

/**
 * Idiomatic Kotlin (Android/JVM) wrapper over `libtorn_note_sdk_core` C-ABI.
 */
@Structure.FieldOrder("ptr", "len", "cap", "status")
open class TornBuffer : Structure(), Structure.ByValue {
    @JvmField var ptr: Pointer? = null
    @JvmField var len: Long = 0
    @JvmField var cap: Long = 0
    @JvmField var status: Int = 0

    fun toByteArrayAndFree(lib: NativeBridge): ByteArray {
        val out: ByteArray
        try {
            if (len < 0L || len > Int.MAX_VALUE.toLong()) {
                throw IllegalStateException("invalid TornBuffer length: $len")
            }
            val safeLen = len.toInt()
            out = if (ptr != null && safeLen > 0) {
                ptr!!.getByteArray(0, safeLen)
            } else {
                ByteArray(0)
            }
        } finally {
            lib.torn_note_sdk_free_buffer(this)
        }
        if (status != 0) {
            throw IllegalStateException("torn-note-sdk error status=$status: ${out.decodeToString()}")
        }
        return out
    }
}

interface NativeBridge : Library {
    fun torn_note_sdk_enroll_device(seed: ByteArray, seedLen: Long, tMax: Int, maxK: Int, hashProfile: Byte): TornBuffer
    fun torn_note_sdk_advance_epoch(stateJson: ByteArray, len: Long): TornBuffer
    fun torn_note_sdk_mint_single_pass_vp(reqJson: ByteArray, len: Long): TornBuffer
    fun torn_note_sdk_build_rfc8693_token_exchange_body(reqJson: ByteArray, len: Long): TornBuffer
    fun torn_note_sdk_free_buffer(buf: TornBuffer)
}

object TornNoteSdk {
    private val native: NativeBridge by lazy { Native.load("torn_note_sdk_core", NativeBridge::class.java) }

    fun enrollDevice(seed: ByteArray, tMax: Int, maxK: Int, shake256: Boolean = false): String {
        require(seed.size == 32) { "seed must be 32 bytes" }
        val buf = native.torn_note_sdk_enroll_device(seed, 32L, tMax, maxK, if (shake256) 1 else 0)
        return buf.toByteArrayAndFree(native).decodeToString()
    }

    fun advanceEpoch(stateJson: String): String {
        val raw = stateJson.encodeToByteArray()
        require(raw.isNotEmpty()) { "stateJson must not be empty" }
        val buf = native.torn_note_sdk_advance_epoch(raw, raw.size.toLong())
        return buf.toByteArrayAndFree(native).decodeToString()
    }

    fun mintSinglePassVp(requestJson: String): String {
        val raw = requestJson.encodeToByteArray()
        require(raw.isNotEmpty()) { "requestJson must not be empty" }
        val buf = native.torn_note_sdk_mint_single_pass_vp(raw, raw.size.toLong())
        return buf.toByteArrayAndFree(native).decodeToString()
    }

    fun buildRfc8693TokenExchangeBody(requestJson: String): ByteArray {
        val raw = requestJson.encodeToByteArray()
        require(raw.isNotEmpty()) { "requestJson must not be empty" }
        val buf = native.torn_note_sdk_build_rfc8693_token_exchange_body(raw, raw.size.toLong())
        return buf.toByteArrayAndFree(native)
    }
}
