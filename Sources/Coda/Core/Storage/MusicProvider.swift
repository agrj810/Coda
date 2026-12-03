import Combine
import CryptoKit
import Foundation
import Security

enum MusicProvider: String, Codable, CaseIterable, Identifiable {
    case netease, qq, kugou, qishui, bodian
    var id: String { rawValue }
    var supportsFavoriteChanges: Bool { supports(.favoriteChanges) }
    var supportsDownloads: Bool { supports(.downloads) }
    /// NetEase's playlistChanges covers track edits only; renaming is wired per platform.
    var supportsPlaylistRename: Bool { self != .netease && supports(.playlistChanges) }
    var name: String {
        switch self { case .netease: return "网易云音乐"; case .qq: return "QQ 音乐"; case .kugou: return "酷狗音乐"; case .qishui: return "汽水音乐"; case .bodian: return "波点音乐" }
    }
}

/// Readable by networking code without depending on the UI's executor.
final class MusicProviderContext: @unchecked Sendable {
    static let shared = MusicProviderContext()
    private let lock = NSLock()
    private let defaults: UserDefaults
    private var provider: MusicProvider
    init(provider: MusicProvider? = nil, defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.provider = provider ?? MusicProvider(rawValue: defaults.string(forKey: "music.provider") ?? "") ?? .netease
    }
    private var revision = UUID()
    var current: MusicProvider { lock.withLock { provider } }
    var authenticationKey: String? {
        "\(current.rawValue):\(ticket):\(current == .netease ? NeteaseClient.shared.authenticationFingerprint ?? "guest" : "platform")"
    }
    var ticket: UUID { lock.withLock { revision } }
    func activate(_ value: MusicProvider) {
        lock.withLock { provider = value; revision = UUID() }
        defaults.set(value.rawValue, forKey: "music.provider")
    }
    func requireNetease() throws {
        guard current == .netease else { throw MusicProviderError.unsupported }
    }
    func check(_ ticket: UUID) throws {
        try Task.checkCancellation()
        guard self.ticket == ticket else { throw CancellationError() }
    }
}

enum MusicProviderError: LocalizedError {
    case unsupported, missingTrack, storage(OSStatus)
    var errorDescription: String? {
        switch self {
        case .unsupported: return "当前音乐平台暂不支持此功能"
        case .missingTrack: return "歌曲来源信息已失效，请重新加载歌单或搜索"
        case .storage(let code): return "账号凭证保存失败（\(code)）"
        }
    }
}

/// Adapter persistence and saved account sessions live in this app's keychain.
/// No cookies or tokens are written to UserDefaults or logs.
final class ProviderCredentialDefaults {
    static let shared = ProviderCredentialDefaults()
    private let service = CodaIdentity.keychainService("music-accounts")
    private var query: [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service] }
    private(set) var lastError: OSStatus?

    /// 钥匙串不可用时的本地兜底（侧载包没有钥匙串权限，SecItemAdd 会回
    /// -34018：账号登录全废）。只在钥匙串写失败时启用，落到 App 自己的
    /// Application Support，文件按「首次解锁后可读」保护，不会被同步或
    /// 备份到别处；钥匙串一旦可用就优先用钥匙串。
    private var fallbackDirectory: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Coda/credentials", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func fallbackURL(forKey key: String) -> URL {
        let name = SHA256.hash(data: Data("\(service)|\(key)".utf8))
            .map { String(format: "%02x", $0) }.joined()
        return fallbackDirectory.appendingPathComponent(name)
    }

    private func readFallback(forKey key: String) -> Data? {
        try? Data(contentsOf: fallbackURL(forKey: key))
    }

    private func writeFallback(_ data: Data, forKey key: String) -> Bool {
        let url = fallbackURL(forKey: key)
        guard (try? data.write(to: url, options: .atomic)) != nil else { return false }
        #if os(iOS)
        // 侧载包里钥匙串不可用时才落到磁盘：加「首次解锁后可读」的
        // 文件保护，至少跟钥匙串一样受设备密码保护。
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
            ofItemAtPath: url.path)
        #endif
        return true
    }
    #if os(macOS)
    // Providers repeatedly read their defaults during request signing. Ask for
    // each credential once per process, including after cancelled authorization.
    // Successful writes replace this cache so a new login takes effect at once.
    private let credentialLock = NSRecursiveLock()
    private var cachedCredentials: [String: Data] = [:]
    private var attemptedReads: Set<String> = []
    #endif
    func data(forKey key: String) -> Data? {
        #if os(macOS)
        credentialLock.lock()
        defer { credentialLock.unlock() }
        if attemptedReads.contains(key) { return cachedCredentials[key] }
        #endif
        var q = query
        q[kSecAttrAccount as String] = key
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        lastError = status == errSecSuccess ? nil : status
        var data = status == errSecSuccess ? result as? Data : nil
        if data == nil {
            // 钥匙串读不到就查本地兜底（侧载包专用）。
            data = readFallback(forKey: key)
        }
        #if os(macOS)
        attemptedReads.insert(key)
        cachedCredentials[key] = data
        #endif
        return data
    }
    func dictionary(forKey key: String) -> [String: Any]? {
        guard let data = data(forKey: key) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
    }
    func string(forKey key: String) -> String? { data(forKey: key).flatMap { String(data: $0, encoding: .utf8) } }
    @discardableResult func set(_ value: Any, forKey key: String) -> Bool {
        #if os(macOS)
        credentialLock.lock()
        defer { credentialLock.unlock() }
        #endif
        let data: Data?
        if let bytes = value as? Data { data = bytes }
        else if let text = value as? String { data = Data(text.utf8) }
        else { data = try? JSONSerialization.data(withJSONObject: value) }
        guard let data else { return false }
        var q = query
        q[kSecAttrAccount as String] = key
        let attributes = [kSecValueData as String: data]
        var status = SecItemUpdate(q as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            q[kSecValueData as String] = data
            q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(q as CFDictionary, nil)
        }
        lastError = status == errSecSuccess ? nil : status
        #if os(macOS)
        if status == errSecSuccess {
            attemptedReads.insert(key)
            cachedCredentials[key] = data
        }
        #endif
        if status != errSecSuccess {
            CarPlayDiagnostics.logKeychain("set", key: key, status: status)
            let stored = writeFallback(data, forKey: key)
            if stored {
                CarPlayDiagnostics.log("credential stored to file fallback (keychain unavailable)")
                return true
            }
        }
        return status == errSecSuccess
    }
    func removeObject(forKey key: String) {
        #if os(macOS)
        credentialLock.lock()
        defer { credentialLock.unlock() }
        #endif
        var q = query; q[kSecAttrAccount as String] = key
        let status = SecItemDelete(q as CFDictionary)
        lastError = status == errSecSuccess || status == errSecItemNotFound ? nil : status
        try? FileManager.default.removeItem(at: fallbackURL(forKey: key))
        #if os(macOS)
        if status == errSecSuccess || status == errSecItemNotFound {
            attemptedReads.insert(key)
            cachedCredentials[key] = nil
        }
        #endif
    }
}

extension Notification.Name {
    static let qqLoginDidUpdate = Notification.Name("coda.qqLoginDidUpdate")
    static let kugouLoginDidUpdate = Notification.Name("coda.kugouLoginDidUpdate")
}

extension Data {
    func md5Hex() -> String { Insecure.MD5.hash(data: self).map { String(format: "%02x", $0) }.joined() }
}
func providerLocalized(_ chinese: String, _ english: String) -> String {
    Locale.preferredLanguages.first?.hasPrefix("zh") == true ? chinese : english
}
