import Foundation
import Security

/// Uses an X9.63 EC private-key representation and RFC4754 signatures.
/// Keys are supplied locally; no identity is embedded in this source file.
public final class AccessoryIdentity {
    public let certificateChain: Data
    private let key: SecKey
    private let publicKey: SecKey

    public convenience init(certificateChain: Data, leafCertificate: Data, privateKeyX963: Data) throws {
        // 👇 核心修复 1：智能修复 leaf.cer 的文本/二进制格式
        let normalizedCert = Self.normalizePEM(leafCertificate)
        
        guard let certificate = SecCertificateCreateWithData(nil, normalizedCert as CFData),
              let publicKey = SecCertificateCopyKey(certificate) else {
            throw ProtocolError.malformed("accessory identity encoding (Leaf cert invalid)")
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

        // 👇 核心修复 2：智能修复 private.x963 的文本/二进制格式，并提取 32 字节
        let normalizedKey = Self.normalizePEM(privateKeyX963)
        let keyBytes = [UInt8](normalizedKey)
        let privD: [UInt8]
        
        if keyBytes.count == 32 {
            privD = keyBytes
        } else {
            var found = false
            var d: [UInt8] = []
            if keyBytes.count > 33 {
                // 在 PKCS#8 中寻找 0x04, 0x20 (OCTET STRING, 长度 32)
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
                throw ProtocolError.malformed("EC private key format (Cannot extract 32 bytes)")
            }
        }
        
        // 3. 手动拼装成严格的 SEC1 DER 格式
        var der = Data()
        der.append(contentsOf: [0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20])
        der.append(contentsOf: privD)
        // P-256 OID
        der.append(contentsOf: [0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07])
        // 公钥 BIT STRING
        der.append(contentsOf: [0xA1, 0x44, 0x03, 0x42, 0x00, 0x04])
        der.append(contentsOf: pubX)
        der.append(contentsOf: pubY)

        // 4. 用完美格式的 DER 创建 SecKey
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 256
        ]
        guard let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
            if let error { throw error.takeRetainedValue() }
            throw ProtocolError.malformed("EC private key creation from DER failed")
        }
        
        try self.init(certificateChain: certificateChain, leafCertificate: normalizedCert, privateKey: key)
    }

    // 👇 辅助函数：自动剥离 PEM 的文本外壳，转为纯二进制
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
