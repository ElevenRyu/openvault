// One request, readable at a glance: who, which secret, for what, for how long. Always
// in this order and place. What the phone itself verified is marked, and the
// requester's own words look different from everything else.

import SwiftUI

func windowText(_ s: UInt64) -> String {
    switch s {
    case 0: return String(localized: "Only this once")
    case 3600: return String(localized: "1 hour")
    case let s where s % 3600 == 0: return String(localized: "\(Int(s / 3600)) hours")
    case let s where s % 60 == 0: return String(localized: "\(Int(s / 60)) minutes")
    default: return String(localized: "\(Int(s)) seconds")
    }
}

/// An icon, what it is, and one quiet line about it.
struct Fact<Main: View, Extra: View>: View {
    let icon: String
    /// What the icon says, for VoiceOver.
    let label: LocalizedStringKey
    @ViewBuilder let main: Main
    @ViewBuilder let extra: Extra
    @ScaledMetric private var width = 28.0

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Image(systemName: icon).font(.body.weight(.medium)).frame(width: width)
                .accessibilityLabel(label)
            VStack(alignment: .leading, spacing: 4) {
                main.font(.body.weight(.semibold))
                extra.font(.subheadline).foregroundStyle(.secondary)
            }
            // Never let the layout cut a text off: it would look complete.
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 14)
    }
}

struct RequestView: View {
    let waiting: Waiting
    let mac: String
    let position: (Int, Int)
    let warning: String?
    let next: () -> Void
    let answer: (Waiting, UInt32?) async -> Void
    @State private var ttl: UInt32
    @State private var busy = false
    /// Off for a moment, so a tap meant for the previous request does not count here.
    @State private var armed = false
    @State private var details = false
    /// The whole command was opened. Needed before approving if the first screen cannot show it.
    @State private var seen = false

    init(
        waiting: Waiting, mac: String, position: (Int, Int), warning: String?,
        next: @escaping () -> Void,
        answer: @escaping (Waiting, UInt32?) async -> Void
    ) {
        self.waiting = waiting
        self.mac = mac
        self.position = position
        self.warning = warning
        self.next = next
        self.answer = answer
        _ttl = State(initialValue: waiting.request.defaultTtl)
    }

    private var request: ApprovalRequest { waiting.request }

    private var choices: [UInt32] {
        Set([0, 900, 3600, 4 * 3600, 8 * 3600, request.defaultTtl])
            .filter { $0 <= request.maxTtl }.sorted()
    }

    private var brief: Shown.Brief? {
        request.command.map { Shown.brief($0.argv) }
    }

    /// Part of the command or of a path is not on this screen.
    private var partial: Bool {
        (brief?.hidden ?? 0) > 0 || (request.command?.cut ?? 0) > 0
            || [request.project, request.command?.dir].contains {
                $0.map { Shown.path($0).hidden > 0 } ?? false
            }
    }

    var body: some View {
        Page {
            VStack(alignment: .leading, spacing: 20) {
                if position.1 > 1 {
                    HStack {
                        Text("Request \(position.0) of \(position.1)").foregroundStyle(.secondary)
                        Spacer()
                        Button("Next", action: next).fontWeight(.medium).disabled(busy)
                    }
                    .font(.subheadline)
                }
                if let warning {
                    Label(warning, systemImage: "exclamationmark.circle")
                        .font(.subheadline).foregroundStyle(.orange)
                        .accessibilityIdentifier("message")
                }
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Label(mac, systemImage: "laptopcomputer")
                            .accessibilityIdentifier("mac")
                        Spacer()
                        TimelineView(.periodic(from: .now, by: 1)) { timeLeft(at: $0.date) }
                    }
                    .font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                    Text(request.items.count == 1 ? "Allow this key?" : "Allow these keys?")
                        .font(.title.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                }
                VStack(spacing: 0) {
                    who
                    Divider().padding(.leading, 42)
                    keys
                    Divider().padding(.leading, 42)
                    command
                    Divider().padding(.leading, 42)
                    howLong
                }
                .padding(.horizontal, 16)
                .background(Color(.secondarySystemBackground), in: .rect(cornerRadius: 20))
                if let reason = request.reason { Claim(text: reason) }
                HStack(alignment: .firstTextBaseline) {
                    (Text(Image(systemName: "checkmark.seal.fill")) + Text(" ")
                        + Text("Verified by this iPhone. The rest is what the Mac reports."))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 12)
                    Button("Details") { open() }.fontWeight(.medium)
                        .accessibilityIdentifier("details")
                }
                .font(.footnote)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } actions: {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                if partial && !seen {
                    Button("Read the whole request first", systemImage: "text.alignleft") { open() }
                        .buttonStyle(PrimaryButton())
                        .accessibilityIdentifier("read")
                } else {
                    Button("Approve with Face ID", systemImage: "faceid") { act(ttl) }
                        .buttonStyle(PrimaryButton())
                        .accessibilityIdentifier("approve")
                        .disabled(request.isExpired)
                }
            }
            Button("Deny", role: .destructive) { act(nil) }
                .buttonStyle(SecondaryButton())
                .accessibilityIdentifier("deny")
        }
        .disabled(busy)
        .allowsHitTesting(armed)
        .task {
            try? await Task.sleep(for: .milliseconds(500))
            armed = true
        }
        .sheet(isPresented: $details) { DetailsView(request: request, mac: mac) }
    }

    private func open() {
        seen = true
        details = true
    }

    private var who: some View {
        Fact(icon: "macwindow", label: "Who asks") {
            Text(Shown.visible(request.app ?? request.process))
        } extra: {
            if let host = request.host { Text("in \(Shown.visible(host))") }
        }
    }

    private var keys: some View {
        VStack(spacing: 0) {
            ForEach(request.items, id: \.name) { i in
                Fact(icon: "key.horizontal", label: "Key") {
                    (Text(i.name).monospaced() + Text(" ")
                        + Text(Image(systemName: "checkmark.seal.fill")).font(.footnote)
                        .foregroundColor(.secondary))
                        .accessibilityLabel(Text("\(i.name), verified by this iPhone"))
                } extra: {
                    if let note = i.note, !note.isEmpty { Text(Shown.visible(note)) }
                    if i.once || i.confirm {
                        Label("Asks every time", systemImage: "exclamationmark.shield")
                            .foregroundStyle(.orange)
                    }
                }
            }
        }
    }

    private var command: some View {
        Fact(icon: "terminal", label: "For which command") {
            if let b = brief {
                VStack(alignment: .leading, spacing: 6) {
                    Text(b.head)
                    if b.hidden > 0 {
                        Button { open() } label: {
                            Label(
                                "\(b.hidden) characters not shown here",
                                systemImage: "ellipsis.rectangle")
                        }
                        .font(.footnote.weight(.semibold)).foregroundStyle(.orange)
                        Text(b.tail)
                    }
                }
                .font(.callout.weight(.medium).monospaced())
            } else {
                Text("Command not known").foregroundStyle(.orange)
            }
        } extra: {
            if let c = request.command {
                if c.argv.contains(where: Shown.hasHidden) {
                    Label("Contains invisible characters", systemImage: "eye.trianglebadge.exclamationmark")
                        .foregroundStyle(.orange)
                }
                if c.argv.contains(where: Shown.hasRightToLeft) {
                    Label("Right-to-left letters, in the order typed", systemImage: "arrow.right")
                        .foregroundStyle(.orange)
                }
                PathText(path: c.dir)
            } else {
                Text("Update openvault on this Mac to see it.")
            }
        }
    }

    private var howLong: some View {
        Fact(icon: "clock", label: "For how long") {
            if request.maxTtl == 0 {
                Text(windowText(0))
            } else {
                Menu {
                    Picker("For how long", selection: $ttl) {
                        ForEach(choices, id: \.self) { Text(windowText(UInt64($0))).tag($0) }
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text(windowText(UInt64(ttl)))
                        Image(systemName: "chevron.up.chevron.down").font(.footnote)
                    }
                    .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
                    .contentShape(.rect)
                }
                .accessibilityIdentifier("duration")
            }
        } extra: {
            Text(reach)
            // Otherwise it is the folder of the command, right above.
            if ttl > 0, let p = request.project, p != request.command?.dir { PathText(path: p) }
        }
    }

    /// What an approval opens: not only the command on screen, unless it is for once.
    private var reach: LocalizedStringKey {
        if ttl == 0 { return "For this command alone" }
        guard let p = request.project else { return "For every program outside of projects" }
        return p == request.command?.dir
            ? "For every program in this project folder" : "For every program in the project"
    }

    private func timeLeft(at now: Date) -> some View {
        // Clamped: the number comes from the Mac.
        let s = Int(min(max(Double(request.expires) - now.timeIntervalSince1970, 0), 86400))
        return Label(
            s == 0 ? String(localized: "Expired") : String(format: "%d:%02d", s / 60, s % 60),
            systemImage: "hourglass"
        )
        .monospacedDigit()
        .foregroundStyle(s == 0 ? .red : s < 60 ? .orange : .secondary)
        .accessibilityLabel(s == 0 ? Text("Expired") : Text("Time left: \(s) seconds"))
    }

    private func act(_ ttl: UInt32?) {
        busy = true
        Task {
            await answer(waiting, ttl)
            busy = false
        }
    }
}

/// A folder in full, its own name first to the eye.
struct PathText: View {
    let path: String

    var body: some View {
        let p = Shown.path(path)
        Group {
            if p.hidden > 0 {
                Text(p.parents).foregroundColor(.orange)
            } else {
                Text(p.parents) + Text(p.name).fontWeight(.semibold).foregroundColor(.primary)
            }
        }
        .accessibilityLabel(Text("in the folder \(Shown.wholePath(path))"))
    }
}

/// The requester's own words: quoted, in a dashed frame, and called unchecked.
struct Claim: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Image(systemName: "quote.bubble").frame(width: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text("“\(Shown.visible(text))”").italic()
                Text("What the requester says. Not checked.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.subheadline)
        .padding(16)
        .overlay {
            RoundedRectangle(cornerRadius: 20)
                .strokeBorder(.tertiary, style: StrokeStyle(lineWidth: 1, dash: [5, 4]))
        }
        .accessibilityElement(children: .combine)
    }
}

/// Everything the Mac sent, in full.
struct DetailsView: View {
    let request: ApprovalRequest
    let mac: String
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                if let c = request.command {
                    Section("Whole command") {
                        Text(Shown.command(c.argv)).font(.callout.monospaced())
                            .textSelection(.enabled)
                        if c.cut > 0 {
                            Label(
                                "The Mac left out \(Int(clamping: c.cut)) characters. Deny if you do not know them.",
                                systemImage: "exclamationmark.triangle"
                            )
                            .foregroundStyle(.orange)
                        }
                    }
                }
                Section {
                    ForEach(request.items, id: \.name) { Text($0.name).monospaced() }
                } header: {
                    Text("Verified by this iPhone")
                } footer: {
                    Text("The Mac cannot get another key with this approval. No value leaves the Mac.")
                }
                Section {
                    if let c = request.command { row("Folder", Shown.wholePath(c.dir)) }
                    row(
                        "Project",
                        request.project.map(Shown.wholePath) ?? String(localized: "None"))
                    row("Programs, newest first", Shown.visible(request.process))
                } header: {
                    Text("Reported by \(mac)")
                } footer: {
                    Text("A time window goes on when the Mac’s screen locks. “openvault lock” on the Mac ends it.")
                }
                if let r = request.reason {
                    Section("What the requester says. Not checked.") {
                        Text("“\(Shown.visible(r))”").italic()
                    }
                }
            }
            .navigationTitle("Details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
        .tint(.primary)
    }

    private func row(_ name: LocalizedStringKey, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(name).font(.footnote).foregroundStyle(.secondary)
            Text(value).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}
