import Foundation

/// Thin Swift wrapper over the canonical `torn-note-sdk-core` C-ABI (`libtorn_note_sdk_core`).
public enum TornNoteHashProfile: UInt8 {
    case blake3 = 0
    case shake256 = 1
}

public enum TornNoteSdkError: Error, LocalizedError, Equatable {
    case emptyInput(String)
    case invalidSeedLength
    case nativeError(status: Int32, detail: String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput(let field):
            return "TornNoteSdk input '\(field)' must not be empty"
        case .invalidSeedLength:
            return "seed must be exactly 32 bytes"
        case .nativeError(let status, let detail):
            return "torn-note-sdk-core error \(status): \(detail)"
        }
    }
}

public final class TornNoteSdk {
    public static func enrollDevice(
        seed: Data,
        tMax: UInt32,
        maxK: UInt32,
        profile: TornNoteHashProfile = .blake3
    ) throws -> String {
        guard seed.count == 32 else {
            throw TornNoteSdkError.invalidSeedLength
        }
        return try seed.withUnsafeBytes { rawPtr in
            guard let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress else {
                throw TornNoteSdkError.emptyInput("seed")
            }
            let buf = torn_note_sdk_enroll_device(ptr, 32, tMax, maxK, profile.rawValue)
            defer { torn_note_sdk_free_buffer(buf) }
            return try consumeUtf8Buffer(buf)
        }
    }

    public static func advanceEpoch(stateJson: String) throws -> String {
        let raw = Data(stateJson.utf8)
        guard !raw.isEmpty else {
            throw TornNoteSdkError.emptyInput("stateJson")
        }
        return try raw.withUnsafeBytes { rawPtr in
            guard let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress else {
                throw TornNoteSdkError.emptyInput("stateJson")
            }
            let buf = torn_note_sdk_advance_epoch(ptr, raw.count)
            defer { torn_note_sdk_free_buffer(buf) }
            return try consumeUtf8Buffer(buf)
        }
    }

    public static func mintSinglePassVp(requestJson: String) throws -> String {
        let raw = Data(requestJson.utf8)
        guard !raw.isEmpty else {
            throw TornNoteSdkError.emptyInput("requestJson")
        }
        return try raw.withUnsafeBytes { rawPtr in
            guard let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress else {
                throw TornNoteSdkError.emptyInput("requestJson")
            }
            let buf = torn_note_sdk_mint_single_pass_vp(ptr, raw.count)
            defer { torn_note_sdk_free_buffer(buf) }
            return try consumeUtf8Buffer(buf)
        }
    }

    public static func buildRfc8693TokenExchangeBody(requestJson: String) throws -> Data {
        let raw = Data(requestJson.utf8)
        guard !raw.isEmpty else {
            throw TornNoteSdkError.emptyInput("requestJson")
        }
        return try raw.withUnsafeBytes { rawPtr in
            guard let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress else {
                throw TornNoteSdkError.emptyInput("requestJson")
            }
            let buf = torn_note_sdk_build_rfc8693_token_exchange_body(ptr, raw.count)
            defer { torn_note_sdk_free_buffer(buf) }
            return try consumeRawBuffer(buf)
        }
    }

    private static func consumeRawBuffer(_ buf: TornBuffer) throws -> Data {
        let data: Data
        if let ptr = buf.ptr, buf.len > 0 {
            data = Data(bytes: ptr, count: buf.len)
        } else {
            data = Data()
        }
        guard buf.status == 0 else {
            let detail = String(data: data, encoding: .utf8) ?? "<non-utf8 native error>"
            throw TornNoteSdkError.nativeError(status: buf.status, detail: detail)
        }
        return data
    }

    private static func consumeUtf8Buffer(_ buf: TornBuffer) throws -> String {
        let data = try consumeRawBuffer(buf)
        guard let text = String(data: data, encoding: .utf8) else {
            throw TornNoteSdkError.nativeError(status: -2, detail: "invalid UTF-8 returned from native SDK")
        }
        return text
    }
}
