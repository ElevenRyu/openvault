// The request screen with made-up data, for anyone without a Mac to pair with.
// Nothing is sent, read or stored: no network, no Keychain, no key.

import LocalAuthentication
import SwiftUI

struct DemoView: View {
    static let mac = String(localized: "Demo Mac")
    static let notice = String(localized: "Demo with sample data. Nothing is sent or unlocked.")

    let exit: () -> Void
    @State private var waiting = Self.requests()
    @State private var current = 0
    @State private var approved: Bool?

    var body: some View {
        NavigationStack {
            Group {
                if waiting.indices.contains(current) {
                    RequestView(
                        waiting: waiting[current], mac: Self.mac,
                        position: (current + 1, waiting.count), warning: Self.notice,
                        next: { current = (current + 1) % waiting.count }, answer: answer
                    )
                    .id(waiting[current].id)
                } else {
                    finished
                }
            }
            .navigationTitle("Demo")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Exit", action: exit) }
        }
        .tint(.primary)
    }

    private var finished: some View {
        Page {
            Status(
                title: approved == true ? String(localized: "Approved") : String(localized: "Denied"),
                detail: Self.notice
            ) {
                Image(systemName: approved == true ? "checkmark.circle" : "xmark.circle")
                    .font(.system(size: 64, weight: .thin))
                    .foregroundStyle(approved == true ? Color.primary : .red)
            }
            .frame(maxHeight: .infinity)
        } actions: {
            Button("Show the demo again") {
                waiting = Self.requests()
                current = 0
            }
            .buttonStyle(PrimaryButton())
            Button("Exit the demo", action: exit).buttonStyle(SecondaryButton())
        }
    }

    private func answer(_ w: Waiting, _ ttl: UInt32?) async {
        // Face ID or the passcode, as a real approval would ask. It guards
        // nothing here, so a phone that has neither goes on.
        let context = LAContext()
        if ttl != nil, context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) {
            let ok = try? await context.evaluatePolicy(
                .deviceOwnerAuthentication, localizedReason: String(localized: "Try an approval. Nothing is unlocked."))
            if ok != true { return }
        }
        approved = ttl != nil
        waiting.removeAll { $0.id == w.id }
        current = 0
    }

    private static func requests() -> [Waiting] {
        [
            request(
                "1", ["demo/github-token": String(localized: "Publishes the website")], "website",
                ["npm", "run", "deploy"], reason: String(localized: "Publish the new start page")),
            request(
                "2",
                [
                    "demo/database-url": String(localized: "Orders database"),
                    "demo/payments-key": String(localized: "Payments, live"),
                ], "shop", ["python", "migrate.py", "--all"], reason: nil),
        ]
    }

    private static func request(
        _ id: String, _ names: KeyValuePairs<String, String>, _ project: String,
        _ command: [String], reason: String?
    ) -> Waiting {
        let items = names.map {
            RequestItem(
                name: $0.key, confirm: $0.key.hasSuffix("payments-key"), once: false, note: $0.value,
                enc: "", ct: "")
        }
        let folder = "/Users/demo/projects/\(project)"
        let r = ApprovalRequest(
            v: 1, id: id, vault: "demo", eph: "", items: items, defaultTtl: 900, maxTtl: 3600,
            project: folder, process: "openvault < zsh < claude < Terminal", app: "Claude Code",
            host: "Terminal", command: ShownCommand(argv: command, dir: folder, cut: 0),
            reason: reason, expires: UInt64(Date().timeIntervalSince1970) + 299)
        return Waiting(request: r, text: "", mac: "demo")
    }
}
