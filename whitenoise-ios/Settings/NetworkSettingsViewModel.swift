import Foundation
import MarmotKit
import Observation

/// What the Network screen needs from the outside world, so the model can be
/// tested without MarmotKit's process-wide policy or the device Keychain.
@MainActor
protocol NetworkSettingsEnvironment: AnyObject {
    func loadSettings() -> NetworkSettings
    func saveSettings(_ settings: NetworkSettings) throws
    func validate(_ policy: NetworkPolicyFfi) throws
    /// The device's notification preview mode, and a setter for it.
    var notificationPreviewMode: NotificationPreviewMode { get set }
    /// Apply to this process: MarmotKit's runtime (when one exists) moves to
    /// the new route on its next connection.
    func apply(_ policy: NetworkPolicyFfi) throws
    func check(_ policy: NetworkPolicyFfi) async throws -> NetworkCheckFfi
    func status() -> NetworkStatusFfi?
}

@MainActor
final class LiveNetworkSettingsEnvironment: NetworkSettingsEnvironment {
    nonisolated deinit {}

    func loadSettings() -> NetworkSettings { NetworkPolicyStore.load() }
    func saveSettings(_ settings: NetworkSettings) throws {
        try NetworkPolicyStore.save(settings)
        HostNetworkRoute.invalidate()
    }
    func validate(_ policy: NetworkPolicyFfi) throws { try validateNetworkPolicy(policy: policy) }
    var notificationPreviewMode: NotificationPreviewMode {
        get { NotificationPreviewStore.mode() }
        set { NotificationPreviewStore.setMode(newValue) }
    }
    func apply(_ policy: NetworkPolicyFfi) throws { _ = try setNetworkPolicy(policy: policy) }

    func check(_ policy: NetworkPolicyFfi) async throws -> NetworkCheckFfi {
        try await NetworkChecker().check(policy: policy)
    }

    func status() -> NetworkStatusFfi? { try? networkStatus() }
}

/// Screen store for `NetworkSettingsView`: the draft the user edits, the
/// saved settings, a connection check, and Save. Nothing is applied until
/// Save, so a half-typed address never becomes the route.
@MainActor
@Observable
final class NetworkSettingsViewModel {
    nonisolated deinit {}

    enum CheckState: Equatable {
        case idle
        case checking
        case finished(NetworkCheckOutcomeFfi, latencyMs: UInt64?)
    }

    var draft: NetworkSettings
    private(set) var saved: NetworkSettings
    private(set) var check: CheckState = .idle
    private(set) var route: NetworkRouteFfi?
    var errorMessage: String?
    private let environment: NetworkSettingsEnvironment
    private var checkTask: Task<Void, Never>?

    init(environment: NetworkSettingsEnvironment? = nil) {
        let environment = environment ?? LiveNetworkSettingsEnvironment()
        self.environment = environment
        let settings = environment.loadSettings()
        draft = settings
        saved = settings
        route = environment.status()?.route
        notificationPreviewMode = environment.notificationPreviewMode
    }

    var preset: NetworkProxyPreset {
        get { NetworkProxyPreset.matching(draft.proxyEndpoint) }
        set {
            if let endpoint = newValue.endpoint {
                draft.proxyEndpoint = endpoint
            } else if NetworkProxyPreset.matching(draft.proxyEndpoint) != .custom {
                // Leave the field empty for a new address rather than keep a
                // preset the user just moved away from.
                draft.proxyEndpoint = ""
            }
            invalidateCheck()
        }
    }

    var hasChanges: Bool { draft != saved }

    /// The field-level problem with the draft, if any, worded for the screen.
    var validationMessage: String? {
        guard draft.usesProxy else { return nil }
        if draft.proxyEndpoint.trimmingCharacters(in: .whitespaces).isEmpty {
            return L10n.string("Enter the proxy’s IP address and port, such as 192.168.1.20:9050.")
        }
        do {
            try environment.validate(draft.ffi)
            return nil
        } catch MarmotKitError.InvalidNetworkPolicy {
            if !draft.isolateCircuits, draft.username.isEmpty != draft.password.isEmpty {
                return L10n.string("Enter both a username and a password, or neither.")
            }
            return L10n.string("Use a numeric address with a port, such as 192.168.1.20:9050. Hostnames aren’t supported.")
        } catch {
            return L10n.string("These settings can’t be used.")
        }
    }

    var canSave: Bool { hasChanges && validationMessage == nil }

    /// Generic previews hide the sender and text on the Lock Screen, not
    /// the timing of delivery through Apple's push service outside Tor.
    var recommendsHidingNotificationContent: Bool {
        draft.usesProxy && notificationPreviewMode != .generic
    }

    func hideNotificationContent() {
        environment.notificationPreviewMode = .generic
        notificationPreviewMode = environment.notificationPreviewMode
    }

    /// Mirrors the device setting, which lives outside this model, so the
    /// view observes changes to it.
    private(set) var notificationPreviewMode: NotificationPreviewMode
    var canCheck: Bool { draft.usesProxy && validationMessage == nil && check != .checking }

    func invalidateCheck() {
        checkTask?.cancel()
        checkTask = nil
        check = .idle
    }

    func runCheck() {
        guard canCheck else { return }
        let policy = draft.ffi
        check = .checking
        checkTask?.cancel()
        checkTask = Task { [environment] in
            let result: CheckState
            do {
                let outcome = try await environment.check(policy)
                result = .finished(outcome.outcome, latencyMs: outcome.latencyMs)
            } catch {
                result = .finished(.proxyUnreachable, latencyMs: nil)
            }
            guard !Task.isCancelled else { return }
            check = result
        }
    }

    /// Persist and apply. Returns whether it took effect.
    @discardableResult
    func save() -> Bool {
        guard canSave else { return false }
        errorMessage = nil
        do {
            let policy = draft.ffi
            // The setter only rejects invalid policies. Validate first, then commit storage
            // before allowing any traffic on the replacement route.
            try environment.validate(policy)
            try environment.saveSettings(draft)
            try environment.apply(policy)
        } catch {
            errorMessage = L10n.string("Couldn’t save network settings. Try again.")
            return false
        }
        saved = draft
        route = environment.status()?.route
        return true
    }

    func refreshStatus() {
        route = environment.status()?.route
        notificationPreviewMode = environment.notificationPreviewMode
    }
}

/// Words for the screen, kept out of the view so tests can pin them.
nonisolated enum NetworkSettingsPresentation {
    static func checkMessage(_ outcome: NetworkCheckOutcomeFfi) -> String {
        switch outcome {
        case .direct: L10n.string("The proxy is off; nothing was checked.")
        case .tor: L10n.string("Connected through Tor.")
        case .proxyNotTor: L10n.string("The proxy works, but traffic doesn’t leave through Tor.")
        case .proxyUnreachable: L10n.string("Nothing answered at this address. Check that Tor is running and accepts connections from this device.")
        case .authenticationFailed: L10n.string("The proxy rejected the username or password.")
        case .proxyCouldNotConnect: L10n.string("The proxy answered but couldn’t reach the internet.")
        case .timedOut: L10n.string("The check timed out. Tor may still be starting; try again in a moment.")
        case .invalidResponse: L10n.string("The check couldn’t read the answer. Try again.")
        }
    }

    static func checkSucceeded(_ outcome: NetworkCheckOutcomeFfi) -> Bool {
        outcome == .tor || outcome == .proxyNotTor
    }

    static func modeTitle(_ mode: NetworkProxyMode) -> String {
        switch mode {
        case .off: L10n.string("Off")
        case .preferred: L10n.string("Preferred")
        case .required: L10n.string("Required")
        }
    }

    static func modeFooter(_ mode: NetworkProxyMode) -> String {
        switch mode {
        case .off:
            L10n.string("White Noise connects directly. Relays and media servers can see your IP address.")
        case .preferred:
            L10n.string("White Noise uses the proxy while it’s reachable. If it stops answering, White Noise connects directly until it’s back, and shows that you’re not protected.")
        case .required:
            L10n.string("White Noise only connects through the proxy. If it stops answering, White Noise stays offline until it’s back.")
        }
    }

    static func presetTitle(_ preset: NetworkProxyPreset) -> String {
        switch preset {
        case .orbot: L10n.string("Orbot or Tor on This Device")
        case .torBrowser: L10n.string("Tor Browser")
        case .custom: L10n.string("Another Device or Custom")
        }
    }
}
