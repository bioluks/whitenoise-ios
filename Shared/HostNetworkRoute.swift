import Foundation
import Network
import os

/// The route the host's own HTTPS fetches (link previews, NIP-05, remote
/// images) take under the device's network policy, so they follow the same
/// proxy MarmotKit does. MarmotKit's traffic never comes through here.
nonisolated enum HostNetworkRoute {
    struct Proxy: Sendable, Equatable {
        let host: String
        let port: UInt16
        let username: String?
        let password: String?
    }

    /// Whether a host fetch may go out at all, and how.
    enum Decision: Equatable {
        case direct
        case proxy(Proxy)
        /// The policy proxies traffic but its address is unusable; refuse
        /// rather than leak the request directly.
        case refuse
    }

    /// The proxy host fetches must use, or `nil` for direct. Throws when the
    /// policy proxies traffic but cannot be followed.
    static func current() throws -> Proxy? {
        switch currentDecision() {
        case .direct: nil
        case .proxy(let proxy): proxy
        case .refuse: throw URLError(.cannotConnectToHost)
        }
    }

    /// The decision for the saved policy. Cached, since every remote image
    /// asks and the saved policy includes a Keychain read; Save calls
    /// `invalidate()`. Each process (app, extension) keeps its own cache.
    static func currentDecision() -> Decision {
        cached.withLock { cached in
            if let cached { return cached }
            let decision = decision(for: NetworkPolicyStore.load())
            cached = decision
            return decision
        }
    }

    /// Forget the cached decision, after the saved policy changed.
    static func invalidate() {
        cached.withLock { $0 = nil }
    }

    private static let cached = OSAllocatedUnfairLock<Decision?>(initialState: nil)

    /// Pure decision, for tests. Preferred mode is proxied too: host fetches
    /// are short, user-visible and never worth leaking for.
    static func decision(for settings: NetworkSettings) -> Decision {
        guard settings.usesProxy else { return .direct }
        guard let (host, port) = parseEndpoint(settings.proxyEndpoint) else { return .refuse }
        guard settings.isolateCircuits || settings.username.isEmpty == settings.password.isEmpty else { return .refuse }
        // With circuit isolation, host fetches get their own random login (and
        // so their own Tor circuit), apart from every profile's traffic.
        let credentials: (String, String)? = settings.isolateCircuits
            ? ("wn-host-\(isolationToken)", isolationToken)
            : (settings.username.isEmpty ? nil : (settings.username, settings.password))
        return .proxy(Proxy(
            host: host,
            port: port,
            username: credentials?.0,
            password: credentials?.1
        ))
    }

    /// `ip:port` or `[ipv6]:port`, numeric only, as MarmotKit requires.
    static func parseEndpoint(_ endpoint: String) -> (String, UInt16)? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespaces)
        let host: Substring
        let portText: Substring
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]"),
                  trimmed[trimmed.index(after: close)...].hasPrefix(":")
            else { return nil }
            host = trimmed[trimmed.index(after: trimmed.startIndex)..<close]
            portText = trimmed[trimmed.index(close, offsetBy: 2)...]
            guard IPv6Address(String(host)) != nil else { return nil }
        } else {
            let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            host = parts[0]
            portText = parts[1]
            guard IPv4Address(String(host)) != nil else { return nil }
        }
        guard let port = UInt16(portText), port != 0 else { return nil }
        return (String(host), port)
    }

    /// One random token per process: stable so a process's host fetches share
    /// a circuit, fresh on every launch.
    private static let isolationToken: String = {
        var bytes = [UInt8](repeating: 0, count: 12)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }()
}

extension HostNetworkRoute.Proxy {
    /// A SOCKS5 hop that resolves names itself and never fails over to a
    /// direct connection.
    nonisolated var configuration: ProxyConfiguration {
        var configuration = ProxyConfiguration(
            socksv5Proxy: .hostPort(
                host: NWEndpoint.Host(host),
                port: NWEndpoint.Port(rawValue: port) ?? .any
            )
        )
        configuration.allowFailover = false
        if let username, let password {
            configuration.applyCredential(username: username, password: password)
        }
        return configuration
    }
}

extension HostNetworkRoute {
    /// Route a URLSession the same way, refusing invalid policies before any dial.
    static func apply(to configuration: URLSessionConfiguration) throws {
        switch currentDecision() {
        case .direct:
            break
        case .proxy(let proxy):
            configuration.proxyConfigurations = [proxy.configuration]
        case .refuse:
            throw URLError(.cannotConnectToHost)
        }
    }
}

extension NWParameters {
    /// Send this connection through `proxy` as a SOCKS5 tunnel to the
    /// connection's hostname: the proxy resolves it. No failover to direct.
    nonisolated func setSOCKSProxy(_ proxy: HostNetworkRoute.Proxy) {
        let privacy = NWParameters.PrivacyContext(description: "White Noise network policy")
        privacy.proxyConfigurations = [proxy.configuration]
        setPrivacyContext(privacy)
    }
}
