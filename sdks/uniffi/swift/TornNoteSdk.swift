import Foundation

/// Thin Swift wrapper over the canonical `torn-note-sdk-core` C-ABI (`libtorn_note_sdk_core`).
public enum TornNoteHashProfile: UInt8 {
    case blake3 = 0
    case shake256 = 1
}

public final class TornNoteSdk {
    public static func enrollDevice(seed: Data, tMax: UInt32, maxK: UInt32, profile: TornNoteHashProfile = .blake3) throws -> String {
        precondition(seed.count == 32, "seed must be 32 bytes")
        return try seed.withUnsafeBytes { rawPtr in
            let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress!
            let buf = torn_note_sdk_enroll_device(ptr, 32, tMax, maxK, profile.rawValue)
            defer { torn_note_sdk_free_buffer(buf) }
            let data = Data(bytes: buf.ptr, count: buf.len)
            guard buf.status == 0, let s = String(data: data, encoding: .utf8) else {
                throw NSError(domain: "TornNoteSdk", code: Int(buf.status))
            }
            return s
        }
    }

    public static func advanceEpoch(stateJson: String) throws -> String {
        let raw = Data(stateJson.utf8)
        return try raw.withUnsafeBytes { rawPtr in
            let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress!
            let buf = torn_note_sdk_advance_epoch(ptr, raw.count)
            defer { torn_note_sdk_free_buffer(buf) }
            let data = Data(bytes: buf.ptr, count: buf.len)
            guard buf.status == 0, let s = String(data: data, encoding: .utf8) else {
                throw NSError(domain: "TornNoteSdk", code: Int(buf.status))
            }
            return s
        }
    }

    public static func mintSinglePassVp(requestJson: String) throws -> String {
        let raw = Data(requestJson.utf8)
        return try raw.withUnsafeBytes { rawPtr in
            let ptr = rawPtr.bindMemory(to: UInt8.self).baseAddress!
            let buf = torn_note_sdk_mint_single_pass_vp(ptr, raw.count)
            defer { torn_note_sdk_free_buffer(buf) }
            let data = Data(bytes: buf.ptr, count: buf.len)
            guard buf.status == 0, let s = String(data: data, encoding: .utf8) else {
                throw NSError(domain: "TornNoteSdk", code: Int(buf.status))
            }
            return s
        }
    }
}
