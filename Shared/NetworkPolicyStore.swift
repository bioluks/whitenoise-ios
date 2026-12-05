import CoreFoundation
import Foundation
import MarmotKit
import Security

/// How strictly White Noise holds its traffic to the configured proxy.
/// Mirrors MarmotKit's `NetworkProxyModeFfi`.
nonisolated enum NetworkProxyMode: String, CaseIterable, Codable, Sendable {
    case off
    case preferred
    case required

    var ffi: NetworkProxyModeFfi {
        switch self {
        case .off: .off
        case .preferred: .preferred
        case .required: .required
        }
    }
}

/// The per-device network settings: one policy for every profile, the main
/// app and the Notification Service Extension. Mode and address live in the
/// shared App Group defaults; both proxy credentials live in the shared
/// Keychain, never in defaults.
nonisolated struct NetworkSettings: Equatable, Sendable {
    var mode: NetworkProxyMode
    /// Numeric `ip:port`. Kept when the mode is Off so switching back on
    /// does not lose the user's LAN address.
    var proxyEndpoint: String
    var username: String
    var password: String
    var isolateCircuits: Bool

    /// What an install that never opened Network Settings gets: direct
    /// connections, exactly as before this feature.
    static let `default` = NetworkSettings(
        mode: .off,
        proxyEndpoint: "",
        username: "",
        password: "",
        isolateCircuits: true
    )

    var ffi: NetworkPolicyFfi {
        NetworkPolicyFfi(
            mode: mode.ffi,
            proxyEndpoint: proxyEndpoint.trimmingCharacters(in: .whitespaces),
            username: username,
            password: password,
            isolateCircuits: isolateCircuits
        )
    }

    var usesProxy: Bool { mode != .off }
}

/// One-tap starting points, so most people never type an address.
nonisolated enum NetworkProxyPreset: String, CaseIterable, Identifiable, Sendable {
    /// Orbot, or Tor running on this device.
    case orbot
    /// Tor Browser's bundled Tor.
    case torBrowser
    /// A Tor daemon or SOCKS5 proxy somewhere else, typed in.
    case custom

    var id: Self { self }

    var endpoint: String? {
        switch self {
        case .orbot: "127.0.0.1:9050"
        case .torBrowser: "127.0.0.1:9150"
        case .custom: nil
        }
    }

    static func matching(_ endpoint: String) -> NetworkProxyPreset {
        let trimmed = endpoint.trimmingCharacters(in: .whitespaces)
        return allCases.first { $0.endpoint == trimmed } ?? .custom
    }
}

/// Reads and writes `NetworkSettings`. Only an unconfigured store defaults to
/// direct connections. If a saved policy cannot be followed, both the host and
/// MarmotKit must refuse it rather than choose a different route.
nonisolated enum NetworkPolicyStore {
    static let modeKey = "network.proxyMode"
    static let endpointKey = "network.proxyEndpoint"
    static let requiresCredentialsKey = "network.requiresProxyCredentials"
    static let isolateKey = "network.isolateCircuits"
    static let configuredKey = "network.configured"
    static let keychainService = "dev.ipf.whitenoise.network-proxy"
    private static let keychainAccount = "password"
    private static let legacyUsernameKey = "network.proxyUsername"

    private struct ProxyCredentials: Codable, Sendable {
        let username: String
        let password: String

        var isValid: Bool {
            Self.isValidComponent(username) && Self.isValidComponent(password)
        }

        private static func isValidComponent(_ value: String) -> Bool {
            (1...255).contains(value.utf8.count) && !value.utf8.contains(0)
        }
    }

    static var defaults: UserDefaults? {
        guard AppContainerConfig.sharedBase() != nil else { return nil }
        return UserDefaults(suiteName: AppContainerConfig.appGroupIdentifier)
    }

    /// Whether the user has ever saved network settings on this device. The
    /// first-run screen uses it to say "Not set" rather than "Off".
    static func hasBeenConfigured(defaults: UserDefaults? = defaults) -> Bool {
        defaults?.bool(forKey: configuredKey) ?? false
    }

    static func load(
        defaults: UserDefaults? = defaults,
        readCredentials: () -> Data? = { readCredentialData() }
    ) -> NetworkSettings {
        guard let defaults else { return blockedSettings() }
        if defaults.object(forKey: legacyUsernameKey) != nil {
            defaults.removeObject(forKey: legacyUsernameKey)
        }
        let storedMode = defaults.object(forKey: modeKey)
        let storedRequirement = defaults.object(forKey: requiresCredentialsKey)
        let storedEndpoint = defaults.object(forKey: endpointKey)
        let storedIsolation = defaults.object(forKey: isolateKey)
        if storedMode == nil, storedRequirement == nil, storedEndpoint == nil,
           storedIsolation == nil, defaults.object(forKey: configuredKey) == nil {
            return .default
        }

        let isolateCircuits = storedIsolation as? Bool ?? true
        guard let rawMode = storedMode as? String, let mode = NetworkProxyMode(rawValue: rawMode) else {
            return blockedSettings(isolateCircuits: isolateCircuits)
        }
        let requiresCredentials: Bool? = (storedRequirement as? NSNumber).flatMap {
            CFGetTypeID($0) == CFBooleanGetTypeID() ? $0.boolValue : nil
        }
        // An active route without a valid marker may be from the old layout;
        // don't assume it was configured without authentication.
        var credentials: ProxyCredentials?
        if requiresCredentials == true, let data = readCredentials(),
           let decoded = try? JSONDecoder().decode(ProxyCredentials.self, from: data), decoded.isValid {
            credentials = decoded
        }
        if mode != .off, requiresCredentials != false, credentials == nil {
            return blockedSettings(isolateCircuits: isolateCircuits)
        }

        return NetworkSettings(
            mode: mode,
            proxyEndpoint: storedEndpoint as? String ?? "",
            username: credentials?.username ?? "",
            password: credentials?.password ?? "",
            isolateCircuits: isolateCircuits
        )
    }

    // Both routing paths reject Required with no usable endpoint, even when
    // circuit isolation would otherwise supply its own credentials.
    private static func blockedSettings(isolateCircuits: Bool = true) -> NetworkSettings {
        NetworkSettings(mode: .required, proxyEndpoint: "", username: "", password: "", isolateCircuits: isolateCircuits)
    }

    static func save(
        _ settings: NetworkSettings,
        defaults: UserDefaults? = defaults,
        storeCredentials: (Data?) throws -> Void = { try writeCredentialData($0) }
    ) throws {
        guard let defaults else { throw NetworkPolicyStoreError.unavailable }
        let credentials = ProxyCredentials(username: settings.username, password: settings.password)
        let hasCredentials = credentials.isValid
        if settings.usesProxy, !hasCredentials, !settings.username.isEmpty || !settings.password.isEmpty {
            throw NetworkPolicyStoreError.unavailable
        }
        let data = hasCredentials ? try JSONEncoder().encode(credentials) : nil
        try storeCredentials(data)
        HostSettingsSaveTiming.measure {
            // Set the requirement before publishing an authenticated route;
            // clear it only after publishing its replacement.
            if hasCredentials { defaults.set(true, forKey: requiresCredentialsKey) }
            defaults.set(settings.mode.rawValue, forKey: modeKey)
            defaults.set(settings.proxyEndpoint.trimmingCharacters(in: .whitespaces), forKey: endpointKey)
            defaults.removeObject(forKey: legacyUsernameKey)
            defaults.set(settings.isolateCircuits, forKey: isolateKey)
            if !hasCredentials { defaults.set(false, forKey: requiresCredentialsKey) }
            defaults.set(true, forKey: configuredKey)
        }
    }

    /// Apply the stored policy to this process. Call it before constructing
    /// any `Marmot`, so the first connection already follows it.
    @discardableResult
    static func applyStoredPolicy() -> Result<UInt64, Error> {
        Result { try setNetworkPolicy(policy: load().ffi) }
    }

    /// Erase App Data clears these with the rest of the device's settings.
    static func erase(defaults: UserDefaults? = defaults) {
        for key in [modeKey, endpointKey, legacyUsernameKey, requiresCredentialsKey, isolateKey, configuredKey] {
            defaults?.removeObject(forKey: key)
        }
        _ = SecItemDelete(credentialsQuery as CFDictionary)
    }

    // MARK: Keychain

    private static var credentialsQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            // The flavor's App Group is also a Keychain access group shared
            // by the main app and the notification extension.
            kSecAttrAccessGroup as String: AppContainerConfig.appGroupIdentifier,
        ]
    }

    private static func readCredentialData() -> Data? {
        var query = credentialsQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    private static func writeCredentialData(_ data: Data?) throws {
        guard let data else {
            let status = SecItemDelete(credentialsQuery as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw NetworkPolicyStoreError.unavailable
            }
            return
        }
        var attributes = credentialsQuery
        attributes[kSecValueData as String] = data
        // The extension reads it on a push wake while the phone may be locked.
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let update = SecItemUpdate(
                credentialsQuery as CFDictionary,
                [kSecValueData as String: data] as CFDictionary
            )
            guard update == errSecSuccess else { throw NetworkPolicyStoreError.unavailable }
        } else if status != errSecSuccess {
            throw NetworkPolicyStoreError.unavailable
        }
    }
}

nonisolated enum NetworkPolicyStoreError: Error {
    case unavailable
}
