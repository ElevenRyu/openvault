// The look shared by every screen: black on white (or the reverse), one
// primary action, colour only where it means something.

import SwiftUI

/// The OpenVault mark: a keyhole in an open ring. Drawn on a 100 x 100 grid;
/// harness/icon.swift renders the app icon from the same path.
struct Mark: Shape {
    var lineWidth = 5.0

    func path(in rect: CGRect) -> Path {
        var lines = Path()
        lines.addArc(
            center: CGPoint(x: 50, y: 50), radius: 42, startAngle: .degrees(-28),
            endAngle: .degrees(-62), clockwise: false)
        lines.move(to: CGPoint(x: 50, y: 46))
        lines.addLine(to: CGPoint(x: 50, y: 68))
        let dot = lineWidth * 1.85
        let p = lines.strokedPath(StrokeStyle(lineWidth: lineWidth, lineCap: .round))
            .union(Path(ellipseIn: CGRect(x: 50 - dot, y: 41 - dot, width: dot * 2, height: dot * 2)))
        let s = min(rect.width, rect.height) / 100
        return p.applying(
            CGAffineTransform(translationX: rect.midX - 50 * s, y: rect.midY - 50 * s)
                .scaledBy(x: s, y: s))
    }
}

#if os(iOS)
enum Links {
    static let project = URL(string: "https://github.com/ElevenRyu/openvault#readme")!
    static let privacy = URL(string: "https://github.com/ElevenRyu/openvault/blob/main/PRIVACY.md")!
}

/// Actions sit at the bottom when everything fits. Otherwise they come after the
/// content, so nobody reaches "Approve" without scrolling past every name.
struct Page<Content: View, Actions: View>: View {
    @ViewBuilder let content: Content
    @ViewBuilder let actions: Actions

    var body: some View {
        GeometryReader { g in
            ScrollView {
                VStack(spacing: 0) {
                    content
                    Spacer(minLength: 32)
                    VStack(spacing: 8) { actions }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 16)
                .frame(maxWidth: .infinity, minHeight: g.size.height)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .background(Color(.systemBackground))
    }
}

/// A centred symbol, title and explanation.
struct Status<Symbol: View>: View {
    let title: String
    let detail: String?
    @ViewBuilder let symbol: Symbol

    var body: some View {
        VStack(spacing: 12) {
            symbol.frame(height: 72).padding(.bottom, 12).accessibilityHidden(true)
            Text(title).font(.title2.weight(.semibold))
            if let detail {
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
            }
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: 300)
    }
}

struct PrimaryButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .multilineTextAlignment(.center)
            .padding(.horizontal, 20)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: 56)
            .foregroundStyle(Color(.systemBackground))
            .background(Color.primary, in: .rect(cornerRadius: 28))
            .opacity(!enabled ? 0.3 : configuration.isPressed ? 0.7 : 1)
    }
}

struct SecondaryButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.medium))
            .frame(maxWidth: .infinity, minHeight: 48)
            .foregroundStyle(configuration.role == .destructive ? Color.red : .primary)
            .contentShape(.rect)
            .opacity(!enabled ? 0.3 : configuration.isPressed ? 0.5 : 1)
    }
}

extension View {
    func panel() -> some View {
        padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(.secondarySystemBackground), in: .rect(cornerRadius: 20))
    }
}
#endif
