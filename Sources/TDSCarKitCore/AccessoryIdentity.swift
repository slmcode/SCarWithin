import Foundation
import Security

/// Uses an X9.63 EC private-key representation and RFC4754 signatures.
/// Keys are supplied locally; no identity is embedded in this source file.
public final class AccessoryIdentity {
    public let certificateChain: Data
    private let key: SecKey
    private let publicKey: SecKey

    public convenience init(certificateChain: Data, leafCertificate: Data, privateKeyX963: Data) throws {
        var certData = Self.normalizePEM(leafCertificate)
        
        // 👇 核心修复：如果传进来的 leaf.cer 格式不对，直接从 certificateChain (p7b) 里暴力提取证书
        if SecCertificateCreateWithData(nil, certData as CFData) == nil {
            if let extracted = Self.extractCertificate(from: certificateChain) {
                certData = extracted
            }
        }
        
        guard let certificate = SecCertificateCreateWithData(nil, certData as CFData),
              let publicKey = SecCertificateCopyKey(certificate) else {
            throw ProtocolError.malformed("accessory identity encoding (Cannot parse cert)")
        }
        
        var error: Unmanaged<CFError>?
        guard let publicKeyData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            if let error { throw error.takeRetainedValue() }
            throw ProtocolError.malformed("EC public key")
        }
        
        let pubKeyBytes = [UInt8](publicKeyData)
        let pubX: [UInt8]
        let pubY: [UInt8]
        if pubKeyBytes.count == 65 && pubKeyBytes[0] == 0x04 {
            pubX = Array(pubKeyBytes[1...32])
            pubY = Array(pubKeyBytes[33...64])
        } else if pubKeyBytes.count == 64 {
            pubX = Array(pubKeyBytes[0...31])
            pubY = Array(pubKeyBytes[32...63])
        } else {
            throw ProtocolError.malformed("EC public key format")
        }

        let normalizedKey = Self.normalizePEM(privateKeyX963)
        let keyBytes = [UInt8](normalizedKey)
        let privD: [UInt8]
        
        if keyBytes.count == 32 {
            privD = keyBytes
        } else {
            var found = false
            var d: [UInt8] = []
            if keyBytes.count > 33 {
                for i in 0..<(keyBytes.count - 33) {
                    if keyBytes[i] == 0x04 && keyBytes[i+1] == 0x20 {
                        d = Array(keyBytes[(i+2)...(i+33)])
                        found = true
                        break
                    }
                }
            }
            if found {
                privD = d
            } else {
                throw ProtocolError.malformed("EC private key format")
            }
        }
        
        var der = Data()
        der.append(contentsOf: [0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20])
        der.append(contentsOf: privD)
        der.append(contentsOf: [0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
        der.append(contentsOf: [0xA1, 0x44, 0x03, 0x42, 0x00, 0x04])
        der.append(contentsOf: pubX)
        der.append(contentsOf: pubY)

        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 256
        ]
        guard let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
            if let error { throw error.takeRetainedValue() }
            throw ProtocolError.malformed("EC private key creation from DER failed")
        }
        
        try self.init(certificateChain: certificateChain, leafCertificate: certData, privateKey: key)
    }

    // 👇 新增：从 p7b (PKCS#7) 数据中暴力搜索 ASN.1 格式的 X.509 证书 (以 0x30 0x82 开头)
    private static func extractCertificate(from chain: Data) -> Data? {
        let bytes = [UInt8](chain)
        for i in 0..<(bytes.count - 4) {
            if bytes[i] == 0x30 && bytes[i+1] == 0x82 {
                let length = Int(bytes[i+2]) << 8 | Int(bytes[i+3])
                if i + 4 + length <= bytes.count {
                    let certData = chain.subdata(in: i..<(i + 4 + length))
                    if SecCertificateCreateWithData(nil, certData as CFData) != nil {
                        return certData
                    }
                }
            }
        }
        return nil
    }

    private static func normalizePEM(_ data: Data) -> Data {
        guard let string = String(data: data, encoding: .utf8) else { return data }
        if string.contains("-----BEGIN") {
            let stripped = string
                .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
                .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
                .replacingOccurrences(of: "-----BEGIN PRIVATE KEY-----", with: "")
                .replacingOccurrences(of: "-----END PRIVATE KEY-----", with: "")
                .replacingOccurrences(of: "-----BEGIN EC PRIVATE KEY-----", with: "")
                .replacingOccurrences(of: "-----END EC PRIVATE KEY-----", with: "")
                .replacingOccurrences(of: "\r", with: "")
                .replacingOccurrences(of: "\n", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if let decoded = Data(base64Encoded: stripped) {
                return decoded
            }
        }
        return data
    }

    public init(certificateChain: Data, leafCertificate: Data, privateKey: SecKey) throws {
        guard !certificateChain.isEmpty, certificateChain.count <= 65536,
              let certificate = SecCertificateCreateWithData(nil, leafCertificate as CFData),
              let publicKey = SecCertificateCopyKey(certificate) else {
            throw ProtocolError.malformed("accessory identity encoding")
        }
        self.key = privateKey
        self.publicKey = publicKey
        self.certificateChain = certificateChain
        let challenge = Data(repeating: 0x5a, count: 32)
        let signature = try sign(challenge: challenge)
        var error: Unmanaged<CFError>?
        guard SecKeyVerifySignature(publicKey, .ecdsaSignatureRFC4754, challenge as CFData, signature as CFData, &error) else {
            throw ProtocolError.malformed("certificate does not match private key")
        }
    }

    public func sign(challenge: Data) throws -> Data {
        guard challenge.count == 32 else { throw ProtocolError.malformed("MFi v3 challenge must be 32 bytes") }
        var error: Unmanaged<CFError>?
        guard let result = SecKeyCreateSignature(key, .ecdsaSignatureRFC4754, challenge as CFData, &error) else {
            if let error { throw error.takeRetainedValue() }
            throw ProtocolError.malformed("ECDSA signing failed")
        }
        return result as Data
    }
}
