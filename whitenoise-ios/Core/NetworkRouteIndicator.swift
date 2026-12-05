import MarmotKit
import SwiftUI

/// A one-line status under the Chats bar when the network route isn't the one
/// the user asked for: Preferred has fallen back to direct connections, or
/// Required can't reach its proxy. Quiet by design, in the same style as the
/// "Syncing…" line, and absent whenever things are as configured.
nonisolated enum NetworkRouteIndicatorState: Equatable {
    case hidden
    /// Preferred mode is connecting directly while the proxy is down.
    case unprotected
    /// Required mode: the proxy is down, so nothing connects.
    case offline

    static func resolve(_ status: NetworkStatusFfi?) -> Self {
        guard let status else { return .hidden }
        switch status.route {
        case .degraded: return .unprotected
        case .blocked: return .offline
        case .direct, .pending, .proxied: return .hidden
        }
    }
}

struct NetworkRouteIndicator: View {
    let state: NetworkRouteIndicatorState
    let onOpenSettings: () -> Void

    var body: some View {
        if state != .hidden {
            Button(action: onOpenSettings) {
                HStack(spacing: 6) {
                    Image(systemName: state == .offline ? "network.slash" : "shield.slash")
                        .imageScale(.small)
                        .accessibilityHidden(true)
                    Text(state == .offline ? "Waiting for Tor" : "Not using Tor")
                        .font(.caption)
                }
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityHint(Text("Opens network settings"))
            .accessibilityIdentifier("chats.network-route")
            .transition(.move(edge: .top).combined(with: .opacity))
        }
    }
}

/// Polls MarmotKit's in-memory route status while visible. The call is a
/// local read, never a connection.
@MainActor
@Observable
final class NetworkRouteMonitor {
    nonisolated deinit {}

    private(set) var state: NetworkRouteIndicatorState = .hidden

    func run(interval: Duration = .seconds(3)) async {
        while !Task.isCancelled {
            let next = NetworkRouteIndicatorState.resolve(try? networkStatus())
            if next != state {
                withAnimation(.smooth) { state = next }
            }
            try? await Task.sleep(for: interval)
        }
    }
}

#Preview("Route indicator") {
    VStack(spacing: 0) {
        NetworkRouteIndicator(state: .unprotected) {}
        NetworkRouteIndicator(state: .offline) {}
    }
}
