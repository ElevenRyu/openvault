import SwiftUI

@main
struct OpenVaultApp: App {
    @State private var enrollment = Enrollment.load()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                if let e = enrollment {
                    RequestsView(enrollment: e) {
                        Enrollment.delete()
                        enrollment = nil
                    }
                } else {
                    PairView { enrollment = $0 }
                }
            }
        }
    }
}

struct Waiting: Identifiable {
    let request: ApprovalRequest
    /// The exact string from the Mac: this is what gets signed.
    let text: String
    var id: String { request.id }
}

struct RequestsView: View {
    let enrollment: Enrollment
    let unpair: () -> Void
    @Environment(\.scenePhase) private var phase
    @State private var waiting: [Waiting] = []
    /// A refresh that was already under way must not bring these back.
    @State private var answered: Set<String> = []
    @State private var message: String?
    @State private var confirmUnpair = false

    var body: some View {
        List {
            if let message {
                Section { Text(message).accessibilityIdentifier("message") }
            }
            ForEach(waiting) { w in
                RequestSection(waiting: w, answer: answer)
            }
        }
        .overlay {
            if waiting.isEmpty && message == nil {
                ContentUnavailableView(
                    "Nothing to approve", systemImage: "checkmark.shield",
                    description: Text(
                        "Requests from your Mac appear here while this app is open. Tailscale must be on."
                    ))
            }
        }
        .navigationTitle("OpenVault")
        .toolbar {
            Menu("More", systemImage: "ellipsis.circle") {
                Button("Unpair this phone", role: .destructive) { confirmUnpair = true }
            }
        }
        .confirmationDialog("Unpair this phone?", isPresented: $confirmUnpair) {
            Button("Unpair", role: .destructive, action: unpair)
        } message: {
            Text("Also run “openvault phone remove” on the Mac.")
        }
        .task(id: phase) {
            while phase == .active, !Task.isCancelled {
                await refresh()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func refresh() async {
        // The Mac only listens while something is waiting, so no answer means nothing to do.
        let r = try? await Transport.call(["op": "pending"], enrollment.pairing)
        let texts = r?["requests"] as? [String] ?? []
        let valid = texts.compactMap { t in
            (try? ApprovalRequest.parse(t, for: enrollment.pairing)).map {
                Waiting(request: $0, text: t)
            }
        }
        waiting = valid.filter { !answered.contains($0.id) }
        if valid.count < texts.count {
            message = "Your Mac sent a request that is not valid. It cannot be approved."
        } else if !waiting.isEmpty {
            message = nil
        }
    }

    private func answer(_ w: Waiting, _ ttl: UInt32?) async {
        do {
            let msg: [String: Any]
            if let ttl {
                let names = w.request.items.map(\.name).joined(separator: ", ")
                msg = try await enrollment.approve(
                    w.request, text: w.text, ttl: ttl,
                    reason: "Approve \(names) — \(windowText(ttl))")
            } else {
                msg = ["op": "deny", "id": w.id]
            }
            let r = try await Transport.call(msg, enrollment.pairing)
            answered.insert(w.id)
            waiting.removeAll { $0.id == w.id }
            if r["ok"] as? Bool == true {
                message = ttl == nil ? "Denied." : "Approved."
            } else {
                message = "The Mac refused: \(r["error"] as? String ?? "unknown error")"
            }
        } catch {
            message = "Not approved: \(error.localizedDescription)"
        }
    }
}

func windowText(_ s: UInt32) -> String {
    switch s {
    case 0: return "this use only"
    case let s where s % 3600 == 0: return s == 3600 ? "1 hour" : "\(s / 3600) hours"
    case let s where s % 60 == 0: return "\(s / 60) minutes"
    default: return "\(s) seconds"
    }
}

struct RequestSection: View {
    let waiting: Waiting
    let answer: (Waiting, UInt32?) async -> Void
    @State private var ttl: UInt32
    @State private var busy = false

    init(waiting: Waiting, answer: @escaping (Waiting, UInt32?) async -> Void) {
        self.waiting = waiting
        self.answer = answer
        _ttl = State(initialValue: waiting.request.defaultTtl)
    }

    private var choices: [UInt32] {
        let r = waiting.request
        return Set([0, 900, 3600, 4 * 3600, 8 * 3600, r.defaultTtl]).filter { $0 <= r.maxTtl }
            .sorted()
    }

    var body: some View {
        let r = waiting.request
        Section {
            ForEach(r.items, id: \.name) { i in
                VStack(alignment: .leading) {
                    Text(i.name).font(.headline.monospaced())
                    if i.once || i.confirm {
                        Label("Needs approval every time", systemImage: "exclamationmark.shield")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
            }
            LabeledContent("Project", value: r.project ?? "none")
            LabeledContent("Process", value: r.process)
            if r.maxTtl == 0 {
                LabeledContent("Allow for", value: windowText(0))
            } else {
                Picker("Allow for", selection: $ttl) {
                    ForEach(choices, id: \.self) { Text(windowText($0)).tag($0) }
                }
            }
            Button("Approve with Face ID", systemImage: "faceid") { act(ttl) }
                .accessibilityIdentifier("approve")
            Button("Deny", systemImage: "xmark", role: .destructive) { act(nil) }
                .accessibilityIdentifier("deny")
        } header: {
            Text(r.items.count == 1 ? "Use this secret?" : "Use these \(r.items.count) secrets?")
        } footer: {
            Text(
                "Names are verified by this phone. Project and process are what the Mac reports. Values stay on the Mac."
            )
        }
        .disabled(busy)
    }

    private func act(_ ttl: UInt32?) {
        busy = true
        Task {
            await answer(waiting, ttl)
            busy = false
        }
    }
}
