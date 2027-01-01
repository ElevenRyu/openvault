// What became of a request, and all earlier ones of every paired Mac.

import SwiftUI

extension HistoryEvent {
    var icon: String {
        switch result {
        case "approved": return "checkmark.circle.fill"
        case "denied": return "xmark.circle.fill"
        case "expired": return "clock.badge.xmark"
        default: return "minus.circle"
        }
    }

    var tint: Color {
        switch result {
        case "approved": return .primary
        case "denied": return .red
        default: return .secondary
        }
    }

    var names: String {
        items.isEmpty ? String(localized: "All keys") : items.joined(separator: ", ")
    }

    /// How the owner answered, in a word.
    var means: String? {
        // Denying does not ask for Face ID.
        guard result == "approved" else { return nil }
        switch how {
        case "touch-id": return String(localized: "Touch ID")
        case "passphrase": return String(localized: "Passphrase")
        case "iphone": return String(localized: "Face ID")
        default: return nil
        }
    }

    /// Anything else the Mac sends is shown, but never as if it were known.
    var who: String? { app.map(Shown.visible) }
}

/// The facts of a request that is over. The same order as while it waited.
struct EventFacts: View {
    let event: HistoryEvent
    let mac: String

    var body: some View {
        VStack(spacing: 0) {
            if let who = event.who {
                Fact(icon: "macwindow", label: "Who asks") { Text(who) } extra: { EmptyView() }
                Divider().padding(.leading, 42)
            }
            Fact(icon: "key.horizontal", label: "Key") {
                Text(event.names).monospaced(!event.items.isEmpty)
            } extra: { EmptyView() }
            Divider().padding(.leading, 42)
            if let program = event.program {
                Fact(icon: "terminal", label: "For which command") {
                    Text(Shown.visible(program)).monospaced()
                } extra: {
                    if let dir = event.dir { PathText(path: dir) }
                }
                Divider().padding(.leading, 42)
            }
            if event.result == "approved", let ttl = event.ttl {
                Fact(icon: "clock", label: "For how long") { Text(windowText(ttl)) } extra: {
                    EmptyView()
                }
                Divider().padding(.leading, 42)
            }
            Fact(icon: "laptopcomputer", label: "Mac") { Text(mac) } extra: { EmptyView() }
        }
        .padding(.horizontal, 16)
        .background(Color(.secondarySystemBackground), in: .rect(cornerRadius: 20))
    }
}

/// A request that needs no answer any more: how it ended, when, and what it was.
struct HandledView: View {
    /// Nil while only the fact that it is over is known.
    let event: HistoryEvent?
    /// From the push, if the Mac itself has not said more yet.
    let outcome: PushOutcome?
    let mac: String
    /// The owner said no, but it had ended before.
    var lateDenial = false
    let done: () -> Void

    var body: some View {
        Page {
            VStack(spacing: 28) {
                VStack(spacing: 10) {
                    Image(systemName: event?.icon ?? HistoryEvent.icon(outcome?.result))
                        .font(.system(size: 52, weight: .regular))
                        .foregroundStyle(event?.tint ?? .primary)
                        .padding(.bottom, 8)
                        .accessibilityHidden(true)
                    Text(event?.title ?? outcome?.title ?? String(localized: "No longer waiting"))
                        .font(.title2.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityIdentifier("handled")
                    if let when {
                        Text(when).foregroundStyle(.secondary)
                    }
                    Text(explanation).font(.subheadline).foregroundStyle(.secondary)
                }
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.top, 40)
                if let event { EventFacts(event: event, mac: mac) }
            }
        } actions: {
            Button("Done", action: done).buttonStyle(PrimaryButton())
        }
    }

    private var when: String? {
        guard let at = event?.at ?? outcome?.at else { return nil }
        let time = Date(timeIntervalSince1970: Double(at)).formatted(date: .omitted, time: .shortened)
        let means = event?.means ?? outcome.flatMap { HistoryEvent.means($0) }
        return [means, time].compactMap { $0 }.joined(separator: " · ")
    }

    private var explanation: String {
        switch event?.result ?? outcome?.result {
        case "approved" where lateDenial:
            return String(
                localized: "Your denial came too late. To end the approval, run “openvault lock” on the Mac.")
        case "approved": return String(localized: "Nothing more to do.")
        case "denied", "expired", "cancelled":
            return String(localized: "No key was handed out.")
        default:
            return String(localized: "\(mac) did not say how it ended.")
        }
    }
}

extension HistoryEvent {
    static func icon(_ result: String?) -> String {
        result.map { HistoryEvent(id: "", result: $0, items: [], asked: 0, at: 0).icon }
            ?? "clock.badge.questionmark"
    }

    static func means(_ o: PushOutcome) -> String? {
        HistoryEvent(id: "", result: o.result, how: o.how, items: [], asked: 0, at: 0).means
    }
}

struct EventRow: View {
    let event: HistoryEvent
    /// Only when there is more than one Mac.
    let mac: String?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Image(systemName: event.icon).foregroundStyle(event.tint).frame(width: 24)
                .accessibilityLabel(event.title)
            VStack(alignment: .leading, spacing: 3) {
                Text(event.names).font(.callout.weight(.medium)).monospaced(!event.items.isEmpty)
                    .lineLimit(2)
                Text(line).font(.footnote).foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
            VStack(alignment: .trailing, spacing: 3) {
                Text(event.date.formatted(date: .omitted, time: .shortened)).monospacedDigit()
                if let mac { Text(mac) }
            }
            .font(.footnote).foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    private var line: String {
        [event.short, event.who, event.dir.map(Shown.folder)].compactMap { $0 }
            .joined(separator: " · ")
    }
}

extension HistoryEvent {
    /// For a list, where the icon already says most of it.
    var short: String {
        switch result {
        case "approved": return means ?? String(localized: "Already allowed")
        case "denied": return String(localized: "Denied")
        case "expired": return String(localized: "Expired")
        default: return String(localized: "Cancelled")
        }
    }
}

struct HistoryView: View {
    let store: HistoryStore
    let macs: [(id: String, name: String)]
    /// Macs that answered, but whose openvault does not keep a history.
    let old: Set<String>
    @Environment(\.dismiss) private var dismiss
    @State private var clearing = false

    private var entries: [HistoryBook.Entry] { store.book.entries }

    private var days: [(Date, [HistoryBook.Entry])] {
        Dictionary(grouping: entries) { Calendar.current.startOfDay(for: $0.event.date) }
            .sorted { $0.key > $1.key }
    }

    var body: some View {
        NavigationStack {
            Group {
                if entries.isEmpty {
                    VStack(spacing: 24) {
                        Status(
                            title: String(localized: "No history yet"),
                            detail: String(localized: "Every approval, denial and expired request will be listed here.")
                        ) {
                            Image(systemName: "clock.arrow.circlepath")
                                .font(.system(size: 52, weight: .light)).foregroundStyle(.secondary)
                        }
                        VStack(spacing: 6) { sources }
                            .font(.footnote).foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity).padding(24)
                } else {
                    list
                }
            }
            .navigationTitle("History")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if !entries.isEmpty {
                        Button("Clear") { clearing = true }
                    }
                }
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            .confirmationDialog(
                "Clear the history on this iPhone?", isPresented: $clearing, titleVisibility: .visible
            ) {
                Button("Clear", role: .destructive) { store.change { $0.clear(now: HistoryStore.now) } }
            } message: {
                Text("The record on each Mac stays.")
            }
        }
        .tint(.primary)
    }

    private var list: some View {
        List {
            ForEach(days, id: \.0) { day, entries in
                Section(Self.title(day)) {
                    ForEach(entries) { e in
                        NavigationLink {
                            HistoryDetail(event: e.event, mac: name(e.mac))
                        } label: {
                            EventRow(event: e.event, mac: macs.count > 1 ? name(e.mac) : nil)
                        }
                    }
                }
            }
            Section {
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    sources
                    Text("Kept for 90 days on this iPhone. Never contains a key’s value.")
                }
            }
        }
    }

    @ViewBuilder private var sources: some View {
        ForEach(macs, id: \.id) { mac in
            if old.contains(mac.id) {
                Text("\(mac.name): only answers from this iPhone. Update openvault there for the rest.")
            } else if let t = store.book.macs[mac.id]?.synced {
                let date = Date(timeIntervalSince1970: Double(t))
                Text("\(mac.name): as of \(date.formatted(date: .abbreviated, time: .shortened))")
            } else {
                Text("\(mac.name): not heard from yet")
            }
        }
    }

    private func name(_ id: String) -> String {
        macs.first { $0.id == id }?.name ?? String(localized: "Removed Mac")
    }

    private static func title(_ day: Date) -> String {
        if Calendar.current.isDateInToday(day) { return String(localized: "Today") }
        if Calendar.current.isDateInYesterday(day) { return String(localized: "Yesterday") }
        return day.formatted(.dateTime.month().day().weekday())
    }
}

struct HistoryDetail: View {
    let event: HistoryEvent
    let mac: String

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Image(systemName: event.icon).foregroundStyle(event.tint)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(event.title).font(.title2.weight(.semibold))
                            .accessibilityAddTraits(.isHeader)
                        Text(
                            [event.means, event.date.formatted(date: .abbreviated, time: .shortened)]
                                .compactMap { $0 }.joined(separator: " · ")
                        )
                        .font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .font(.title2)
                EventFacts(event: event, mac: mac)
                if event.result == "approved" {
                    Text("Arguments of the command are not kept, because they can contain a secret.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(24)
        }
        .navigationBarTitleDisplayMode(.inline)
    }
}
