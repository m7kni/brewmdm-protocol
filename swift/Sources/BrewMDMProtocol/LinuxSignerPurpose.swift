import Foundation

/// The closed set of purposes the Linux signer admits.
public enum LinuxSignerProtocolV1 {
    private typealias Shared = DeviceEnrollmentCommitmentProtocolV1
    private typealias LogLimits = EndpointLogStreamLimitsV1
    private typealias LockLimits = VersionLockVisibilityLimitsV1

    /// Every request the signer must not sign gets this one answer.
    public enum Refusal: Error, Equatable, Sendable { case refused }

    /// `nil` marks a text frame. Its bound is `reasonUtf8Bytes`.
    private static let logBatchWidths: [Int?] = [
        nil, DeviceAuthenticationV2Limits.uuidBytes,
        LogLimits.unsignedIntegerFrameBytes, LogLimits.unsignedIntegerFrameBytes, LogLimits.unsignedIntegerFrameBytes,
        LogLimits.digestBytes, LogLimits.digestBytes,
    ]
    private static let versionLockWidths: [Int?] = [
        nil, 1, Int(LockLimits.uuidBytes), Int(LockLimits.uuidBytes), Int(LockLimits.uuidBytes),
        Int(LockLimits.digestBytes), Int(LockLimits.unsignedIntegerFrameBytes), Int(LockLimits.uuidBytes),
        Int(LockLimits.unsignedIntegerFrameBytes), Int(LockLimits.digestBytes), nil, nil, nil,
    ]

    /// Decides whether the signer may sign `signedBytes` for `purpose`. `publicKey` is the signer's own
    /// device key. It refuses an unlisted purpose, bytes laid out for any other purpose, and a record
    /// that names the fingerprint of another key. It does not show that a challenge is genuine.
    @discardableResult
    public static func requireAdmissible(
        purpose: String, signedBytes: Data, publicKey: String
    ) throws -> LinuxSignerPurposeV1 {
        do {
            let bytes = Data(signedBytes)
            guard let admitted = LinuxSignerPurposeV1(rawValue: purpose),
                admitted.rawValue.utf8.elementsEqual(purpose.utf8)
            else { throw Refusal.refused }
            let key = try DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey)
            let fingerprint = Data(BrewMDMCryptoSHA256.hash(data: key))
            let frames = try Shared.parseFrames(bytes, maximumCount: admitted.signedFrames)
            guard frames.count == admitted.signedFrames,
                frames[0] == Data(admitted.firstFrame.utf8)
            else { throw Refusal.refused }
            switch admitted {
            case .deviceAuthenticationV2:
                _ = try DeviceAuthenticationProtocolV2.parseSignedBytes(bytes)
            case .deviceEnrollmentCommitmentV2:
                _ = try DeviceEnrollmentCommitmentProtocolV2.parseSignedBytes(bytes)
            case .deviceEnrollmentBindingV5:
                _ = try DeviceEnrollmentBindingProtocolV5.parseSignedBytes(bytes)
                guard frames[7] == fingerprint else { throw Refusal.refused }
            case .endpointLogBatchV1:
                try requireWidths(frames, logBatchWidths)
            case .versionLockApplicationReceiptV1:
                try requireWidths(frames, versionLockWidths)
                guard frames[1] == Data([UInt8(LockLimits.protocolVersion)]), frames[5] == fingerprint
                else { throw Refusal.refused }
            }
            return admitted
        } catch { throw Refusal.refused }
    }

    private static func requireWidths(_ frames: [Data], _ widths: [Int?]) throws {
        guard frames.count == widths.count,
            zip(frames, widths).allSatisfy({ frame, width in
                if let width { return frame.count == width }
                return frame.count <= Int(LockLimits.reasonUtf8Bytes)
            })
        else { throw Refusal.refused }
    }
}
