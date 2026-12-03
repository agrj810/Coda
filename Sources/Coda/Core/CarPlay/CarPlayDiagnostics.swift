// CarPlayDiagnostics.swift — 侧载包（TrollStore / 未签名签名）专用的 CarPlay
// 现场记录。
//
// 为什么要这个：未签名的侧载包在车机上可能「图标列出来、点进去黑屏」——
// 这种情况外面看不到任何信息，分不清是 CarPlay 场景压根没起来、起来后
// 崩了，还是根模板没装上。这里把关键节点按时间写进 App 的
// Documents/CarPlay.log（app 打开了 UIFileSharingEnabled，用「文件」App
// 的「我的 iPhone → Coda」直接能看到这份日志），不用连 Xcode 也能取证。
//
// 只在 CarPlay 这条线上写，不碰播放/网络等其它路径，也不是埋点。

import Foundation

public enum CarPlayDiagnostics {
    public static let fileName = "CarPlay.log"

    private static let lock = NSLock()

    public static func log(_ message: String) {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let line = "\(formatter.string(from: Date())) \(message)\n"
        lock.lock()
        defer { lock.unlock() }
        let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let url = directory.appendingPathComponent(fileName)
        guard let data = line.data(using: .utf8) else { return }
        if let handle = try? FileHandle(forWritingTo: url) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: data)
        } else {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// 记录一次钥匙串操作的返回码，配合 ProviderCredentialDefaults 的兜底
    /// 一起看：-34018 就是「签名里没有钥匙串权限」。
    public static func logKeychain(_ operation: String, key: String, status: OSStatus) {
        log("keychain \(operation) key=\(key) status=\(status)")
    }
}
