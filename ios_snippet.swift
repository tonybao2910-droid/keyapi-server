//
//  KeyGate.swift  -  gan vao app iOS
//
//  Luong chay:
//    1. App mo -> lay UDID (identifierForVendor, luu Keychain cho on dinh)
//    2. Chua co token -> hien man "Nhap key" -> POST /api/v1/activate
//    3. Co token -> POST /api/v1/verify moi lan mo app / moi 6 gio
//    4. Token luu trong Keychain (khong nam trong UserDefaults -> kho crack vat)
//
import Foundation
import UIKit
import Security

final class KeyGate {
    static let shared = KeyGate()
    static let baseURL = "https://KEYAPI-CUA-BAN.onrender.com"   // <-- sua

    // MARK: UDID
    private(set) lazy var udid: String = {
        if let saved = Keychain.read("udid") { return saved }
        let raw = UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
        // salt nhe de kho doan giua cac app
        let v = SHA256.hash(raw + "|tiktokbuff")
        Keychain.write("udid", v)
        return v
    }()

    // MARK: API
    private func post(_ path: String, _ body: [String: Any]) async throws -> [String: Any] {
        var req = URLRequest(url: URL(string: Self.baseURL + path)!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        if let err = obj["error"] as? String {
            throw KeyGateError.api(tag: err, msg: obj["msg"] as? String ?? err)
        }
        if let http = resp as? HTTPURLResponse, http.statusCode >= 400 {
            throw KeyGateError.http(http.statusCode)
        }
        return obj
    }

    func activate(key: String) async throws -> Int {
        let d = try await post("/api/v1/activate", ["key": key.uppercased(), "udid": udid])
        guard let token = d["token"] as? String else { throw KeyGateError.badResponse }
        Keychain.write("token", token)
        Keychain.write("key", key.uppercased())
        return d["days_left"] as? Int ?? 0
    }

    func verify() async throws -> Int {
        guard let token = Keychain.read("token") else { throw KeyGateError.notActivated }
        do {
            let d = try await post("/api/v1/verify", ["token": token])
            return d["days_left"] as? Int ?? 0
        } catch KeyGateError.api(let tag, _) where tag == "token_het_han" {
            guard let key = Keychain.read("key") else { throw KeyGateError.notActivated }
            return try await activate(key: key)
        }
    }

    func logout() {
        Keychain.delete("token"); Keychain.delete("key")
    }
}

enum KeyGateError: Error {
    case notActivated, badResponse
    case http(Int)
    case api(tag: String, msg: String)
}

// MARK: - Keychain helper
enum Keychain {
    private static let service = Bundle.main.bundleIdentifier ?? "app"

    static func write(_ key: String, _ value: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: key]
        SecItemDelete(q as CFDictionary)
        var add = q
        add[kSecValueData as String] = value.data(using: .utf8)!
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }

    static func read(_ key: String) -> String? {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: key,
                                kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitOne]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(_ key: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: key]
        SecItemDelete(q as CFDictionary)
    }
}

// MARK: - Vi du dung trong AppDelegate / SceneDelegate
/*
final class GateViewController: UIViewController {
    override func viewDidLoad() {
        super.viewDidLoad()
        Task {
            do {
                let days = try await KeyGate.shared.verify()
                await MainActor.run { self.showApp(days: days) }
            } catch KeyGateError.notActivated {
                await MainActor.run { self.showKeyInputScreen() }
            } catch {
                await MainActor.run { self.showOfflineScreen() }   // khong co mang
            }
        }
    }

    func userEntered(key: String) {
        Task {
            do {
                let days = try await KeyGate.shared.activate(key: key)
                await MainActor.run { self.showApp(days: days) }
            } catch KeyGateError.api(_, let msg) {
                await MainActor.run { self.alert(msg) }
            } catch { await MainActor.run { self.alert("Loi ket noi") } }
        }
    }
}
*/
