import Foundation
import Testing
@testable import whitenoise_ios
@testable import MarmotKit

struct NetworkPolicyStoreTests {
    @Test func aNeverConfiguredDeviceConnectsDirectly() throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }

        let settings = NetworkPolicyStore.load(defaults: defaults, readCredentials: { nil })
        #expect(settings == .default)
        #expect(settings.mode == .off)
        #expect(!NetworkPolicyStore.hasBeenConfigured(defaults: defaults))
    }

    @Test func savedSettingsRoundTripWithNeitherCredentialInDefaults() throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        var keychain: Data?
        let saved = NetworkSettings(
            mode: .required,
            proxyEndpoint: " 192.168.1.20:9050 ",
            username: "tor-user",
            password: "synthetic-secret",
            isolateCircuits: false
        )

        defaults.set(saved.username, forKey: "network.proxyUsername")
        try NetworkPolicyStore.save(saved, defaults: defaults, storeCredentials: { keychain = $0 })
        #expect(defaults.object(forKey: "network.proxyUsername") == nil)
        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: { keychain })

        #expect(loaded.mode == .required)
        #expect(loaded.proxyEndpoint == "192.168.1.20:9050")
        #expect(loaded.username == "tor-user")
        #expect(loaded.password == "synthetic-secret")
        #expect(!loaded.isolateCircuits)
        #expect(NetworkPolicyStore.hasBeenConfigured(defaults: defaults))
        #expect(defaults.bool(forKey: NetworkPolicyStore.requiresCredentialsKey))
        let domain = try #require(defaults.persistentDomain(forName: suite))
        #expect(!domain.values.contains { $0 is Data })
        let plist = try PropertyListSerialization.data(fromPropertyList: domain, format: .xml, options: 0)
        let contents = String(decoding: plist, as: UTF8.self)
        #expect(!contents.contains(saved.username))
        #expect(!contents.contains(saved.password))
        let data = try #require(keychain)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: String]
        #expect(json == ["username": saved.username, "password": saved.password])
    }

    @Test func aFailedCredentialWritePreservesTheSavedPolicy() throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        var saved = NetworkSettings.default
        saved.mode = .preferred
        saved.proxyEndpoint = "127.0.0.1:9050"
        try NetworkPolicyStore.save(saved, defaults: defaults, storeCredentials: { _ in })

        var replacement = saved
        replacement.mode = .required
        replacement.proxyEndpoint = "127.0.0.1:9150"
        replacement.username = "new-user"
        replacement.password = "new-secret"

        #expect(throws: NetworkPolicyStoreError.self) {
            try NetworkPolicyStore.save(replacement, defaults: defaults, storeCredentials: { _ in
                throw NetworkPolicyStoreError.unavailable
            })
        }
        #expect(NetworkPolicyStore.load(defaults: defaults, readCredentials: { nil }) == saved)
    }

    @Test(arguments: [NetworkProxyMode.preferred, .required])
    func lockedKeychainBlocksSavedAuthenticationUntilCredentialsReturn(_ mode: NetworkProxyMode) throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        var keychain: Data?
        let saved = NetworkSettings(
            mode: mode, proxyEndpoint: "127.0.0.1:9050",
            username: "tor-user", password: "synthetic-secret", isolateCircuits: true
        )
        try NetworkPolicyStore.save(saved, defaults: defaults, storeCredentials: { keychain = $0 })

        let locked = NetworkPolicyStore.load(defaults: defaults, readCredentials: { nil })
        #expect(locked.ffi.mode == .required)
        #expect(locked.ffi.proxyEndpoint.isEmpty)
        #expect(HostNetworkRoute.decision(for: locked) == .refuse)
        #expect(NetworkPolicyStore.load(defaults: defaults, readCredentials: { keychain }) == saved)
    }

    @Test(arguments: [
        "not JSON", #"{"username":"tor-user"}"#, #"{"username":"tor-user","password":""}"#,
        #"{"username":"tor\u0000user","password":"synthetic-secret"}"#,
    ])
    func malformedCredentialsNeverEnableAnAnonymousProxy(_ payload: String) throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(NetworkProxyMode.required.rawValue, forKey: NetworkPolicyStore.modeKey)
        defaults.set("127.0.0.1:9050", forKey: NetworkPolicyStore.endpointKey)
        defaults.set(true, forKey: NetworkPolicyStore.requiresCredentialsKey)

        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: { Data(payload.utf8) })
        #expect(HostNetworkRoute.decision(for: loaded) == .refuse)
    }

    @Test(arguments: [nil, "not-a-mode"] as [String?])
    func aConfiguredStoreWithAnUnreadableModeRefusesTraffic(_ storedMode: String?) throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(true, forKey: NetworkPolicyStore.configuredKey)
        defaults.set(storedMode, forKey: NetworkPolicyStore.modeKey)
        defaults.set(false, forKey: NetworkPolicyStore.requiresCredentialsKey)

        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: { nil })
        #expect(HostNetworkRoute.decision(for: loaded) == .refuse)
    }

    @Test(arguments: [nil, 0] as [Int?])
    func anUnreadableCredentialMarkerDoesNotEnableAnonymousProxying(_ marker: Int?) throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(NetworkProxyMode.preferred.rawValue, forKey: NetworkPolicyStore.modeKey)
        defaults.set("127.0.0.1:9050", forKey: NetworkPolicyStore.endpointKey)
        defaults.set(marker, forKey: NetworkPolicyStore.requiresCredentialsKey)

        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: { nil })
        #expect(HostNetworkRoute.decision(for: loaded) == .refuse)
    }

    @Test func aLegacyPlaintextUsernameIsRemovedWithoutEnablingProxyTraffic() throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(NetworkProxyMode.required.rawValue, forKey: NetworkPolicyStore.modeKey)
        defaults.set("127.0.0.1:9050", forKey: NetworkPolicyStore.endpointKey)
        defaults.set("legacy-tor-user", forKey: "network.proxyUsername")

        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: { Data("legacy-password".utf8) })
        #expect(HostNetworkRoute.decision(for: loaded) == .refuse)
        #expect(defaults.object(forKey: "network.proxyUsername") == nil)
    }

    @Test func aSavedProxyWithNoCredentialsDoesNotNeedAnUnlockedKeychain() throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let saved = NetworkSettings(
            mode: .required, proxyEndpoint: "127.0.0.1:9050", username: "", password: "", isolateCircuits: false
        )
        var authenticated = saved
        authenticated.username = "tor-user"
        authenticated.password = "synthetic-secret"
        var keychain: Data?
        try NetworkPolicyStore.save(authenticated, defaults: defaults, storeCredentials: { keychain = $0 })
        try #require(keychain != nil)
        try NetworkPolicyStore.save(saved, defaults: defaults, storeCredentials: { keychain = $0 })

        #expect(keychain == nil)
        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: {
            Issue.record("A proxy without saved credentials must not query the Keychain")
            return nil
        })
        #expect(loaded == saved)
    }

    @Test func anExplicitlyDisabledProxyStaysOffWhenTheKeychainLocks() throws {
        let (defaults, suite) = try networkDefaults()
        defer { defaults.removePersistentDomain(forName: suite) }
        let saved = NetworkSettings(
            mode: .off, proxyEndpoint: "127.0.0.1:9050",
            username: "tor-user", password: "synthetic-secret", isolateCircuits: false
        )
        try NetworkPolicyStore.save(saved, defaults: defaults, storeCredentials: { _ in })

        let loaded = NetworkPolicyStore.load(defaults: defaults, readCredentials: { nil })
        #expect(HostNetworkRoute.decision(for: loaded) == .direct)
    }

    @Test func unavailableAppGroupDefaultsRefuseTraffic() {
        let loaded = NetworkPolicyStore.load(defaults: nil, readCredentials: { nil })
        #expect(HostNetworkRoute.decision(for: loaded) == .refuse)
    }

    @Test func rawModeValuesArePersistedAndMustNotDrift() {
        #expect(NetworkProxyMode.off.rawValue == "off")
        #expect(NetworkProxyMode.preferred.rawValue == "preferred")
        #expect(NetworkProxyMode.required.rawValue == "required")
    }

    @Test func presetsMatchTheirWellKnownPorts() {
        #expect(NetworkProxyPreset.matching("127.0.0.1:9050") == .orbot)
        #expect(NetworkProxyPreset.matching(" 127.0.0.1:9150") == .torBrowser)
        #expect(NetworkProxyPreset.matching("192.168.1.20:9050") == .custom)
        #expect(NetworkProxyPreset.matching("") == .custom)
    }
}

struct HostNetworkRouteTests {
    @Test func offIsDirectAndAProxyModeIsNeverDirect() {
        #expect(HostNetworkRoute.decision(for: .default) == .direct)
        for mode in [NetworkProxyMode.preferred, .required] {
            var settings = NetworkSettings.default
            settings.mode = mode
            settings.proxyEndpoint = "192.168.1.20:9050"
            guard case .proxy(let proxy) = HostNetworkRoute.decision(for: settings) else {
                Issue.record("\(mode) must route through the proxy")
                continue
            }
            #expect(proxy.host == "192.168.1.20")
            #expect(proxy.port == 9050)
        }
    }

    @Test func anUnusableAddressRefusesInsteadOfGoingDirect() {
        for endpoint in ["", "tor.lan:9050", "192.168.1.20", "192.168.1.20:0", "[fd00::2]"] {
            var settings = NetworkSettings.default
            settings.mode = .required
            settings.proxyEndpoint = endpoint
            #expect(HostNetworkRoute.decision(for: settings) == .refuse, "\(endpoint)")
        }
    }

    @Test func isolationReplacesFixedCredentialsWithItsOwn() {
        var settings = NetworkSettings.default
        settings.mode = .required
        settings.proxyEndpoint = "[fd00::2]:9150"
        settings.username = "fixed-user"
        settings.password = "fixed-pass"
        settings.isolateCircuits = true
        guard case .proxy(let isolated) = HostNetworkRoute.decision(for: settings) else {
            Issue.record("expected a proxy route"); return
        }
        #expect(isolated.host == "fd00::2")
        #expect(isolated.username != "fixed-user")
        #expect(isolated.username?.isEmpty == false)

        settings.isolateCircuits = false
        guard case .proxy(let fixed) = HostNetworkRoute.decision(for: settings) else {
            Issue.record("expected a proxy route"); return
        }
        #expect(fixed.username == "fixed-user")
        #expect(fixed.password == "fixed-pass")
    }
}

@MainActor
struct NetworkSettingsViewModelTests {
    @Test func savingDoesNotApplyWhenStorageFails() {
        let environment = FakeNetworkEnvironment()
        environment.failSave = true
        let model = NetworkSettingsViewModel(environment: environment)
        model.draft.mode = .required
        model.draft.proxyEndpoint = "192.168.1.20:9050"

        #expect(!model.save())
        #expect(model.errorMessage != nil)
        #expect(environment.applied.isEmpty)
        #expect(model.saved == .default)
    }

    @Test func aSuccessfulSaveBecomesTheSavedState() {
        let environment = FakeNetworkEnvironment()
        let model = NetworkSettingsViewModel(environment: environment)
        model.draft.mode = .preferred
        model.draft.proxyEndpoint = "127.0.0.1:9050"

        #expect(model.canSave)
        #expect(model.save())
        #expect(environment.stored == model.draft)
        #expect(!model.hasChanges)
    }

    @Test func anEmptyOrRejectedAddressBlocksSaveAndCheck() {
        let environment = FakeNetworkEnvironment()
        let model = NetworkSettingsViewModel(environment: environment)
        model.draft.mode = .required
        #expect(model.validationMessage != nil)
        #expect(!model.canSave && !model.canCheck)

        environment.rejectPolicy = true
        model.draft.proxyEndpoint = "tor.lan:9050"
        #expect(model.validationMessage != nil)
        #expect(!model.canSave)
    }

    @Test func turningTheProxyOffIgnoresAHalfTypedAddress() {
        let environment = FakeNetworkEnvironment()
        environment.settings.mode = .required
        environment.settings.proxyEndpoint = "127.0.0.1:9050"
        let model = NetworkSettingsViewModel(environment: environment)
        model.draft.proxyEndpoint = "192.168."
        model.draft.mode = .off
        #expect(model.validationMessage == nil)
        #expect(model.canSave)
    }

    @Test func choosingAPresetFillsItsAddressAndCustomClearsIt() {
        let model = NetworkSettingsViewModel(environment: FakeNetworkEnvironment())
        model.draft.mode = .required
        model.preset = .torBrowser
        #expect(model.draft.proxyEndpoint == "127.0.0.1:9150")
        model.preset = .custom
        #expect(model.draft.proxyEndpoint.isEmpty)
    }

    @Test func proxiedUsersAreOfferedToHideNotificationContent() {
        let environment = FakeNetworkEnvironment()
        environment.notificationPreviewMode = .senderAndMessage
        let model = NetworkSettingsViewModel(environment: environment)
        #expect(!model.recommendsHidingNotificationContent)
        model.draft.mode = .required
        #expect(model.recommendsHidingNotificationContent)
        model.hideNotificationContent()
        #expect(environment.notificationPreviewMode == .generic)
        #expect(!model.recommendsHidingNotificationContent)
    }

    @Test func routeStatesMapToTheQuietIndicator() {
        func status(_ route: NetworkRouteFfi) -> NetworkStatusFfi {
            NetworkStatusFfi(
                mode: .preferred, proxyEndpoint: "127.0.0.1:9050", authenticated: false,
                isolateCircuits: true, route: route, generation: 1, hostConfigured: true
            )
        }
        #expect(NetworkRouteIndicatorState.resolve(nil) == .hidden)
        #expect(NetworkRouteIndicatorState.resolve(status(.proxied)) == .hidden)
        #expect(NetworkRouteIndicatorState.resolve(status(.pending)) == .hidden)
        #expect(NetworkRouteIndicatorState.resolve(status(.direct)) == .hidden)
        #expect(NetworkRouteIndicatorState.resolve(status(.degraded)) == .unprotected)
        #expect(NetworkRouteIndicatorState.resolve(status(.blocked)) == .offline)
    }
}

@MainActor
private final class FakeNetworkEnvironment: NetworkSettingsEnvironment {
    nonisolated deinit {}
    var settings = NetworkSettings.default
    var stored: NetworkSettings?
    var applied: [NetworkPolicyFfi] = []
    var failSave = false
    var rejectPolicy = false
    var notificationPreviewMode = NotificationPreviewMode.generic

    func loadSettings() -> NetworkSettings { settings }

    func saveSettings(_ settings: NetworkSettings) throws {
        if failSave { throw NetworkPolicyStoreError.unavailable }
        stored = settings
    }

    func validate(_ policy: NetworkPolicyFfi) throws {
        if rejectPolicy { throw MarmotKitError.InvalidNetworkPolicy(details: "test") }
    }

    func apply(_ policy: NetworkPolicyFfi) throws { applied.append(policy) }

    func check(_ policy: NetworkPolicyFfi) async throws -> NetworkCheckFfi {
        NetworkCheckFfi(outcome: .tor, latencyMs: 1)
    }

    func status() -> NetworkStatusFfi? { nil }
}

private func networkDefaults() throws -> (UserDefaults, String) {
    let suite = "dev.ipf.whitenoise.ios.tests.network.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suite))
    defaults.removePersistentDomain(forName: suite)
    return (defaults, suite)
}
