import CommonCrypto
import CryptoKit
import Foundation
import Security

/// A backup of everything a reinstall loses (patch 0021): the WireGuard setup (server key, every
/// device, the next ready device with its key) and the settings worth keeping. Saved as a file the
/// user puts somewhere (Files, iCloud Drive), so it's encrypted with a passphrase they type:
/// PBKDF2-HMAC-SHA256 makes an AES-256-GCM key, and GCM also authenticates the header, so a wrong
/// passphrase or a changed byte both fail to open, and nothing is restored from either.
/// The format is plain enough to open anywhere: JSON with base64 fields, `box` = nonce|ciphertext|tag.
struct SetupBackup: Codable {
    static let fileExtension = "tetherbackup"
    static let minimumPassphrase = 12

    /// Why a new backup's passphrase isn't good enough, nil when it is. The file can be tried
    /// offline as often as anyone likes, so PBKDF2 only slows guessing: a passphrase among the first
    /// guesses (spaces, a repeat, a run like 123456789012, a common word with digits) gives no cover.
    /// Restoring takes any passphrase, so a file made before this check still opens.
    static func passphraseProblem(_ passphrase: String) -> String? {
        let squeezed = passphrase.lowercased().filter { !$0.isWhitespace }
        if squeezed.isEmpty { return "Spaces alone don't make a passphrase." }
        if passphrase.count < minimumPassphrase { return "At least \(minimumPassphrase) characters. A few unrelated words is easiest." }
        if Set(squeezed).count < 5 { return "Too repetitive. Try a few unrelated words." }
        let letters = squeezed.filter(\.isLetter)
        if runs.contains(where: { $0.contains(squeezed) || (letters.count >= 6 && $0.contains(letters)) }) {
            return "That's a run of keys, among the first guesses."
        }
        if letters.isEmpty || commonWords.contains(where: { letters == $0 || (letters.hasPrefix($0) && letters.count < $0.count + 4) }) {
            return "Too easy to guess. Try a few unrelated words, like a short odd sentence."
        }
        return nil
    }

    /// Keyboard rows and counting, forwards and back, twice over so a run can start anywhere.
    private static let runs: [String] = ["1234567890", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm",
                                         "qwertyuiopasdfghjklzxcvbnm", "1qaz2wsx3edc4rfv5tgb", "!@#$%^&*()"]
        .flatMap { [String(repeating: $0, count: 3), String(String(repeating: $0, count: 3).reversed())] }
    /// The words most leaked passwords are built on, compared with the digits and symbols removed.
    private static let commonWords = ["password", "passphrase", "pass", "letmein", "iloveyou", "welcome", "admin",
                                      "qwerty", "abc", "monkey", "dragon", "football", "baseball", "sunshine", "princess",
                                      "trustno", "master", "secret", "hello", "freedom", "whatever", "shadow", "superman",
                                      "tether", "wireguard", "backup", "iphone", "hotspot", "changeme", "default", "test"]

    var created: Date
    /// The build that made it, for the restore screen.
    var madeBy: String
    var setup: WireGuardSetup
    var meter: DataMeter?
    var batteryGuard: BatteryGuard?
    var vpnMode: Bool?
    var wifiMode: Bool?

    enum Failure: Error, CustomStringConvertible, Equatable {
        case wrongPassphrase
        case notABackup
        case newerFormat
        case damaged(String)
        case cryptoFailed(Int32)

        var description: String {
            switch self {
            case .wrongPassphrase: "Wrong passphrase, or the file was changed. Nothing was restored."
            case .notABackup: "This isn't a Tether backup file. Nothing was restored."
            case .newerFormat: "This backup was made by a newer Tether. Update Tether, then restore it."
            case let .damaged(why): "The backup opened, but its setup isn't usable (\(why)). Nothing was restored."
            case let .cryptoFailed(status): "Encryption failed (\(status))."
            }
        }
    }

    private struct Envelope: Codable {
        var format = "tether-backup"
        var v = 1
        var kdf = "pbkdf2-hmac-sha256"
        var iterations: Int
        var salt: Data
        var cipher = "aes-256-gcm"
        var box: Data

        /// Everything but the box, authenticated with it, so the header can't be swapped either.
        var header: Data { Data("\(format)|\(v)|\(kdf)|\(iterations)|\(salt.base64EncodedString())|\(cipher)".utf8) }
    }

    /// OWASP's 2023 figure for PBKDF2-HMAC-SHA256: about half a second on an iPhone.
    static let iterations = 600_000
    /// What a file may ask for when opened: more would only stall the phone.
    private static let iterationRange = 100_000...10_000_000

    /// The encrypted file. Opens it again before returning, so a file that comes back has been
    /// shown to restore with this passphrase. Slow (the key derivation): not on the main thread.
    func sealed(passphrase: String) throws -> Data {
        var salt = Data(count: 16)
        let status = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        guard status == errSecSuccess else { throw Failure.cryptoFailed(status) }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let plain = try encoder.encode(self)
        var envelope = Envelope(iterations: Self.iterations, salt: salt, box: Data())
        let key = try Self.key(passphrase: passphrase, salt: salt, iterations: envelope.iterations)
        guard let box = try AES.GCM.seal(plain, using: key, authenticating: envelope.header).combined else {
            throw Failure.cryptoFailed(-1)
        }
        envelope.box = box
        let out = try encoder.encode(envelope)
        let back = try Self.open(out, passphrase: passphrase)
        guard back.setup == setup else { throw Failure.damaged("it didn't read back the same") }
        return out
    }

    /// Opens and checks a backup file. Throws `Failure` for anything that isn't a good backup.
    static func open(_ data: Data, passphrase: String) throws -> SetupBackup {
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data), envelope.format == "tether-backup" else {
            throw Failure.notABackup
        }
        guard envelope.v == 1, envelope.kdf == "pbkdf2-hmac-sha256", envelope.cipher == "aes-256-gcm" else { throw Failure.newerFormat }
        guard iterationRange.contains(envelope.iterations), envelope.salt.count >= 16 else { throw Failure.notABackup }
        let key = try key(passphrase: passphrase, salt: envelope.salt, iterations: envelope.iterations)
        let plain: Data
        do {
            plain = try AES.GCM.open(AES.GCM.SealedBox(combined: envelope.box), using: key, authenticating: envelope.header)
        } catch {
            throw Failure.wrongPassphrase
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let backup = try? decoder.decode(SetupBackup.self, from: plain) else { throw Failure.damaged("it doesn't decode") }
        try backup.check()
        return backup
    }

    /// What the server would refuse or the setup can't hold, caught before anything is saved.
    private func check() throws {
        guard setup.serverPrivateKey.count == 32 else { throw Failure.damaged("the server key isn't 32 bytes") }
        let everyone = setup.serverPeers
        guard everyone.allSatisfy({ $0.publicKey.count == 32 }) else { throw Failure.damaged("a device key isn't 32 bytes") }
        guard Set(everyone.map(\.address)).count == everyone.count else { throw Failure.damaged("two devices share an address") }
        if let ready = setup.ready, ready.privateKey.count != 32 { throw Failure.damaged("the next device's key isn't 32 bytes") }
    }

    private static func key(passphrase: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        let password = Array(passphrase.precomposedStringWithCanonicalMapping.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = salt.withUnsafeBytes { s in
            password.withUnsafeBufferPointer { p in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                     p.baseAddress.map { UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self) }, p.count,
                                     s.bindMemory(to: UInt8.self).baseAddress, s.count,
                                     CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                                     &derived, derived.count)
            }
        }
        guard status == kCCSuccess else { throw Failure.cryptoFailed(status) }
        defer { derived.withUnsafeMutableBytes { _ = memset($0.baseAddress!, 0, $0.count) } }
        return SymmetricKey(data: derived)
    }

    /// The server's public key, short, so the restore screen can say whether it's the one running now.
    static func fingerprint(_ setup: WireGuardSetup) -> String {
        String(setup.serverPublicKey.base64EncodedString().prefix(8))
    }

    /// "Tether-Backup-2026-11-29.tetherbackup"
    static func fileName(now: Date = Date()) -> String {
        "Tether-Backup-\(DataMeter.key(now, .current)).\(fileExtension)"
    }
}
