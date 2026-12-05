import MarmotKit
import SwiftUI

/// Proxy Settings: route White Noise through Tor (or any SOCKS5 proxy). Reached from
/// Settings and, before any profile exists, from the Welcome screen, so the
/// proxy is in place before the first connection is ever made.
struct NetworkSettingsView: View {
    @State private var model: NetworkSettingsViewModel
    @Environment(\.dismiss) private var dismiss
    /// When shown from Welcome, Save also closes the sheet.
    let dismissesOnSave: Bool

    init(model: NetworkSettingsViewModel? = nil, dismissesOnSave: Bool = false) {
        _model = State(initialValue: model ?? NetworkSettingsViewModel())
        self.dismissesOnSave = dismissesOnSave
    }

    var body: some View {
        Form {
            Section {
                Picker("Proxy Mode", selection: $model.draft.mode) {
                    ForEach(NetworkProxyMode.allCases, id: \.self) { mode in
                        Text(NetworkSettingsPresentation.modeTitle(mode)).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("network.mode")
                .onChange(of: model.draft.mode) { _, _ in model.invalidateCheck() }
            } footer: {
                Text(NetworkSettingsPresentation.modeFooter(model.draft.mode))
            }

            if model.draft.usesProxy {
                proxySection
                privacySection
                checkSection
                if model.recommendsHidingNotificationContent {
                    notificationsSection
                }
            }
        }
        .listSectionSpacing(.compact)
        .localizedNavigationTitle("Proxy")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") {
                    if model.save(), dismissesOnSave { dismiss() }
                }
                .disabled(!model.canSave)
                .accessibilityIdentifier("network.save")
            }
        }
        .alert(
            "Proxy Settings",
            isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.errorMessage ?? "")
        }
        .onAppear { model.refreshStatus() }
    }

    private var proxySection: some View {
        Section {
            Picker("Tor Runs On", selection: $model.preset) {
                ForEach(NetworkProxyPreset.allCases) { preset in
                    Text(NetworkSettingsPresentation.presetTitle(preset)).tag(preset)
                }
            }
            .accessibilityIdentifier("network.preset")

            LabeledContent("Address") {
                TextField(text: $model.draft.proxyEndpoint, prompt: Text(verbatim: "192.168.1.20:9050")) {
                    Text("Address")
                }
                .multilineTextAlignment(.trailing)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.numbersAndPunctuation)
                .font(.body.monospacedDigit())
                .onChange(of: model.draft.proxyEndpoint) { _, _ in model.invalidateCheck() }
                .accessibilityIdentifier("network.address")
            }
        } header: {
            Text("SOCKS5 Proxy")
        } footer: {
            if let message = model.validationMessage {
                Text(message).foregroundStyle(.red)
            } else if model.preset == .custom {
                Text("For Tor on another device in your network, enter its IP address and SOCKS port. Tor must accept connections from this device (SocksPort and SocksPolicy).")
            }
        }
    }

    private var privacySection: some View {
        Section {
            WNToggle(isOn: $model.draft.isolateCircuits) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Separate Circuit per Profile")
                    Text("Give each profile and other app traffic separate SOCKS credentials so Tor can isolate their circuits. Circuits can still share an exit.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .onChange(of: model.draft.isolateCircuits) { _, _ in model.invalidateCheck() }
            .accessibilityIdentifier("network.isolate")

            if !model.draft.isolateCircuits {
                LabeledContent("Username") {
                    TextField(text: $model.draft.username, prompt: Text("Optional")) { Text("Username") }
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textContentType(.username)
                }
                LabeledContent("Password") {
                    SecureField(text: $model.draft.password, prompt: Text("Optional")) { Text("Password") }
                        .multilineTextAlignment(.trailing)
                        .textContentType(.password)
                }
            }
        } header: {
            Text("Privacy")
        }
    }

    private var notificationsSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                Label {
                    Text("Apple delivers push notifications outside Tor and can see when they arrive. Hiding previews keeps the sender and message text off your Lock Screen, but does not hide notification timing from Apple.")
                        .font(.callout)
                } icon: {
                    Image(systemName: "bell.badge")
                }
                WNButton(title: "Hide Notification Content", emphasis: .secondary, size: .standard) {
                    model.hideNotificationContent()
                }
                .accessibilityIdentifier("network.hide-notification-content")
            }
            .padding(.vertical, 4)
        } header: {
            Text("Notifications")
        }
    }

    private var checkSection: some View {
        Section {
            WNButton(
                title: "Test Connection",
                systemImage: "checkmark.shield",
                emphasis: .secondary,
                size: .standard,
                isLoading: model.check == .checking
            ) {
                model.runCheck()
            }
            .disabled(!model.canCheck)
            .listRowInsets(EdgeInsets(top: 12, leading: 16, bottom: 12, trailing: 16))
            .accessibilityIdentifier("network.test")

            if case .finished(let outcome, let latency) = model.check {
                NetworkCheckResultRow(outcome: outcome, latencyMs: latency)
            }
        } footer: {
            Text("Asks the Tor Project, through the proxy only, whether your connection arrives over Tor. Nothing else is contacted.")
        }
    }
}

private struct NetworkCheckResultRow: View {
    let outcome: NetworkCheckOutcomeFfi
    let latencyMs: UInt64?

    var body: some View {
        let ok = NetworkSettingsPresentation.checkSucceeded(outcome)
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(NetworkSettingsPresentation.checkMessage(outcome))
                if ok, let latencyMs {
                    Text(L10n.formatted("Proxy answered in %lld ms", Int64(clamping: latencyMs)))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        } icon: {
            Image(systemName: outcome == .tor ? "checkmark.circle.fill" : (ok ? "exclamationmark.circle.fill" : "xmark.circle.fill"))
                .foregroundStyle(outcome == .tor ? .green : (ok ? .orange : .red))
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("network.check-result")
    }
}

#if DEBUG
@MainActor
private final class PreviewNetworkEnvironment: NetworkSettingsEnvironment {
    nonisolated deinit {}
    var settings: NetworkSettings
    init(_ settings: NetworkSettings) { self.settings = settings }
    func loadSettings() -> NetworkSettings { settings }
    func saveSettings(_ settings: NetworkSettings) throws { self.settings = settings }
    func validate(_ policy: NetworkPolicyFfi) throws {}
    var notificationPreviewMode = NotificationPreviewMode.senderAndMessage
    func apply(_ policy: NetworkPolicyFfi) throws {}
    func check(_ policy: NetworkPolicyFfi) async throws -> NetworkCheckFfi {
        NetworkCheckFfi(outcome: .tor, latencyMs: 840)
    }
    func status() -> NetworkStatusFfi? { nil }
}

#Preview("Network — Off") {
    NavigationStack {
        NetworkSettingsView(model: NetworkSettingsViewModel(environment: PreviewNetworkEnvironment(.default)))
    }
}

#Preview("Network — LAN Tor, Dark") {
    var settings = NetworkSettings.default
    settings.mode = .required
    settings.proxyEndpoint = "192.168.1.20:9050"
    return NavigationStack {
        NetworkSettingsView(model: NetworkSettingsViewModel(environment: PreviewNetworkEnvironment(settings)))
    }
    .preferredColorScheme(.dark)
}
#endif
