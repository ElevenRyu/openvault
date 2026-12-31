import SwiftUI
import UserNotifications

@main
struct OpenVaultApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @State private var macs = Enrollment.loadAll()
    // `-demo` starts in the demo, for screenshots in the Simulator.
    @State private var demo = ProcessInfo.processInfo.arguments.contains("-demo")

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                if macs.isEmpty {
                    PairView(paired: macs, demo: { demo = true }) { add($0) }
                } else {
                    RequestsView(
                        macs: macs, add: add, rename: rename, answeredBy: answeredBy, remove: remove)
                }
            }
            .tint(.primary)
            // Never on a paired phone: it would hide real requests.
            .fullScreenCover(isPresented: .constant(demo && macs.isEmpty)) {
                DemoView { demo = false }
            }
            // For the notification extension, also after an update from one Mac.
            .task { macs.forEach(share) }
        }
    }

    private func share(_ e: Enrollment) { MacNames.set(e.title(among: macs), tag: e.pairing.tag) }

    private func add(_ e: Enrollment) {
        if let i = macs.firstIndex(where: { $0.id == e.id }) {
            MacNames.delete(tag: macs[i].pairing.tag)
            macs[i] = e
        } else {
            macs.append(e)
        }
        macs.forEach(share)
    }

    private func rename(_ id: String, to name: String?) {
        change(id) { $0.custom = name }
    }

    /// The Mac answered under this pairing.
    private func answeredBy(_ e: Enrollment, saying name: String?) {
        guard macs.contains(where: { $0.id == e.id && $0.pairing.key == e.pairing.key }) else {
            return
        }
        change(e.id) {
            if $0.confirmed == false { $0.confirmed = true }
            // Only for a pairing made without a name, and only once: a Mac cannot
            // rename itself later, and so cannot start to look like another one.
            if $0.reported == nil, Pairing.label($0.pairing.name) == nil {
                $0.reported = Pairing.label(name)
            }
        }
    }

    /// Starts from the copy that is current now, never from one a task kept.
    private func change(_ id: String, _ edit: (inout Enrollment) -> Void) {
        guard let i = macs.firstIndex(where: { $0.id == id }) else { return }
        var e = macs[i]
        edit(&e)
        guard e.confirmed != macs[i].confirmed || e.reported != macs[i].reported
            || e.custom != macs[i].custom
        else { return }
        // Keeping the old name is better than showing one that will not last.
        guard (try? e.save()) != nil else { return }
        macs[i] = e
        macs.forEach(share)
    }

    private func remove(_ e: Enrollment) {
        e.delete()
        MacNames.delete(tag: e.pairing.tag)
        macs.removeAll { $0.id == e.id }
        macs.forEach(share)
        if macs.isEmpty { Push.shared.stop() }
    }
}

struct Waiting: Identifiable {
    let request: ApprovalRequest
    /// The exact string from the Mac: this is what gets signed.
    let text: String
    /// The Mac it came from, over its own channel: only that one gets the answer.
    let mac: String
    var id: String { "\(mac)/\(request.id)" }
}

enum Notice: Equatable {
    case approved, denied, invalid
    /// The request of a tapped notification is not waiting any more.
    case gone
    /// `request` is set while that request can still be answered.
    case failed(String, request: String?)
}

struct RequestsView: View {
    let macs: [Enrollment]
    let add: (Enrollment) -> Void
    let rename: (String, String?) -> Void
    let answeredBy: (Enrollment, String?) -> Void
    let remove: (Enrollment) -> Void
    @Environment(\.scenePhase) private var phase
    @State private var waiting: [Waiting] = []
    /// The request on screen. It stays there while it waits, whatever else arrives.
    @State private var current: String?
    /// A refresh that was already under way must not bring these back.
    @State private var answered: Set<String> = []
    @State private var notice: Notice?
    /// Macs whose last answer had a request that is not valid.
    @State private var invalid: Set<String> = []
    @State private var managing = false
    /// Polls without an answer from the Mac since a notification was tapped.
    @State private var silent = 0
    private var push: Push { .shared }

    var body: some View {
        Group {
            if push.opened != nil {
                // Never show another or an old request in place of the one that was tapped.
                searching.frame(maxWidth: .infinity, maxHeight: .infinity).padding(24)
            } else if let i = waiting.firstIndex(where: { $0.id == current }) {
                RequestView(
                    waiting: waiting[i], mac: name(waiting[i].mac), position: (i + 1, waiting.count),
                    warning: warning(for: waiting[i].id), next: next, answer: answer
                )
                .id(waiting[i].id)
            } else {
                idle.frame(maxWidth: .infinity, maxHeight: .infinity).padding(24)
            }
        }
        .navigationTitle("OpenVault")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            Button("Macs", systemImage: "laptopcomputer") { managing = true }
        }
        .sheet(isPresented: $managing) {
            MacsView(macs: macs, add: add, rename: rename, remove: remove)
        }
        .onChange(of: push.opened) { silent = 0 }
        .onChange(of: macs.map(\.id)) {
            let known = Set(macs.map(\.id))
            waiting.removeAll { !known.contains($0.mac) }
            invalid.formIntersection(known)
        }
        // Each Mac is asked on its own, so one that is away does not hold up another.
        .task(id: Poll(phase: phase, macs: macs.map { $0.id + $0.pairing.key })) {
            // An old result or request says nothing about now.
            if phase == .background {
                if notice == .approved || notice == .denied || notice == .gone { notice = nil }
                waiting = []
                invalid = []
                // Not a fresh one: the app may be starting because of that tap.
                if silent >= 3 { push.opened = nil }
            }
            if phase == .active {
                UNUserNotificationCenter.current().removeAllDeliveredNotifications()
                if push.address == nil { await push.registerIfAllowed() }
            }
            guard phase == .active else { return }
            await withTaskGroup(of: Void.self) { group in
                for mac in macs {
                    group.addTask { @MainActor in
                        while !Task.isCancelled {
                            await refresh(mac)
                            try? await Task.sleep(for: .seconds(2))
                        }
                    }
                }
            }
        }
    }

    private struct Poll: Equatable {
        let phase: ScenePhase
        let macs: [String]
    }

    private func name(_ id: String) -> String {
        macs.first { $0.id == id }?.title(among: macs) ?? "removed Mac"
    }

    /// The Mac of the tapped notification, if it says one.
    private var target: Enrollment? {
        macs.first { $0.pairing.tag == push.opened?.mac }
    }

    @ViewBuilder private var idle: some View {
        switch notice {
        case nil:
            Status(
                title: "Nothing to approve",
                detail:
                    "Requests from your \(macs.count == 1 ? "Mac" : "Macs") appear here while this app is open. Tailscale must be on."
            ) { Mark().aspectRatio(1, contentMode: .fit) }
        case .approved:
            Status(title: "Approved", detail: nil) { symbol("checkmark.circle", .green) }
        case .denied:
            Status(title: "Denied", detail: nil) { symbol("xmark.circle", .red) }
        case .invalid:
            Status(title: "Invalid request", detail: invalidText) {
                symbol("exclamationmark.circle", .orange)
            }
        case .gone:
            Status(title: "Not waiting any more", detail: Self.goneText) {
                symbol("clock.badge.xmark", .secondary)
            }
        case .failed(let text, _):
            Status(title: "Not approved", detail: text) {
                symbol("exclamationmark.circle", .orange)
            }
        }
    }

    @ViewBuilder private var searching: some View {
        if silent < 3 {
            ProgressView("Asking \(target.map { name($0.id) } ?? "your Mac")…")
        } else {
            Status(
                title: "\(target.map { name($0.id) } ?? "Your Mac") does not answer",
                detail:
                    "The request was probably answered or has expired. If not, check that Tailscale is on. Still trying."
            ) { symbol("clock.badge.questionmark", .secondary) }
        }
    }

    private func symbol(_ name: String, _ color: Color) -> some View {
        Image(systemName: name).font(.system(size: 64, weight: .thin)).foregroundStyle(color)
    }

    private var invalidText: String {
        let who = invalid.map(name).sorted().joined(separator: ", ")
        return "\(who.isEmpty ? "Your Mac" : who) sent a request that is not valid. It cannot be approved."
    }

    private static let goneText = "This request was answered, cancelled or has expired."

    private func warning(for id: String) -> String? {
        if case .failed(let text, let request) = notice, request == id { return text }
        if !invalid.isEmpty { return invalidText }
        switch notice {
        case .gone: return "The request you opened is not waiting any more. This is another one."
        case .failed(let text, let request) where request == nil || request == id: return text
        default: return nil
        }
    }

    private func next() {
        guard let i = waiting.firstIndex(where: { $0.id == current }) else { return }
        current = waiting[(i + 1) % waiting.count].id
    }

    /// Requests keep their place; new ones go to the end.
    private func show(_ list: [Waiting]) {
        waiting = list
        if !list.contains(where: { $0.id == current }) { current = list.first?.id }
    }

    private func refresh(_ mac: Enrollment) async {
        // A tag for a Mac that was removed from this phone.
        if let tag = push.opened?.mac, !macs.contains(where: { $0.pairing.tag == tag }) {
            notice = .gone
            push.opened = nil
        }
        // The Mac only listens while something is waiting, so no answer means nothing to do.
        var ask: [String: Any] = ["op": "pending"]
        ask["push"] = push.address
        let opened = push.opened
        let r = try? await Transport.call(ask, mac.pairing)
        // The app was suspended meanwhile: this answer may be old.
        if Task.isCancelled { return }
        let texts = r?["requests"] as? [String] ?? []
        let valid = texts.compactMap { t in
            (try? ApprovalRequest.parse(t, for: mac.pairing)).map {
                Waiting(request: $0, text: t, mac: mac.id)
            }
        }
        let before = Set(waiting.map(\.id))
        let fresh = valid.filter { !answered.contains($0.id) }
        var list = waiting.compactMap { w in
            w.mac == mac.id ? fresh.first { $0.id == w.id } : w
        }
        list += fresh.filter { !before.contains($0.id) }
        show(list)
        if valid.count < texts.count {
            invalid.insert(mac.id)
            if waiting.isEmpty { notice = .invalid }
        } else {
            invalid.remove(mac.id)
            switch notice {
            case .invalid:
                if !waiting.isEmpty { notice = nil }
            case .failed, .gone:
                // Keep the reason readable until there is something new to decide.
                if waiting.contains(where: { !before.contains($0.id) }) { notice = nil }
            default: if !waiting.isEmpty { notice = nil }
            }
        }
        if let tap = opened, tap == push.opened, tap.mac == nil || tap.mac == mac.pairing.tag {
            silent = r == nil ? silent + 1 : 0
            if let w = waiting.first(where: { $0.mac == mac.id && $0.request.id == tap.request }) {
                current = w.id
                push.opened = nil
            } else if r != nil {
                if notice != .invalid { notice = .gone }
                push.opened = nil
            }
        }
        // Only a Mac that saved the pairing can answer under it.
        if r != nil { answeredBy(mac, r?["name"] as? String) }
        if r?["push"] as? Bool == true, push.address == nil { await push.enable() }
    }

    private func answer(_ w: Waiting, _ ttl: UInt32?) async {
        guard let mac = macs.first(where: { $0.id == w.mac }) else { return }
        do {
            let msg: [String: Any]
            if let ttl {
                let names = w.request.items.map(\.name).joined(separator: ", ")
                msg = try await mac.approve(
                    w.request, text: w.text, ttl: ttl,
                    reason: "Approve \(names) on \(name(mac.id)) — \(windowText(ttl))")
            } else {
                msg = ["op": "deny", "id": w.request.id]
            }
            let r = try await Transport.call(msg, mac.pairing)
            answered.insert(w.id)
            show(waiting.filter { $0.id != w.id })
            if r["ok"] as? Bool == true {
                notice = ttl == nil ? .denied : .approved
            } else {
                let why = r["error"] as? String ?? "unknown error"
                notice = .failed("\(name(mac.id)) refused: \(why)", request: nil)
            }
        } catch {
            let what = ttl == nil ? "Not denied" : "Not approved"
            notice = .failed(
                "\(what) on \(name(mac.id)): \(error.localizedDescription)", request: w.id)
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

struct RequestView: View {
    let waiting: Waiting
    let mac: String
    let position: (Int, Int)
    let warning: String?
    let next: () -> Void
    let answer: (Waiting, UInt32?) async -> Void
    @Environment(\.dynamicTypeSize) private var textSize
    @State private var ttl: UInt32
    @State private var busy = false
    /// Off for a moment, so a tap meant for the previous request does not count here.
    @State private var armed = false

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

    private var choices: [UInt32] {
        let r = waiting.request
        return Set([0, 900, 3600, 4 * 3600, 8 * 3600, r.defaultTtl]).filter { $0 <= r.maxTtl }
            .sorted()
    }

    var body: some View {
        let r = waiting.request
        Page {
            VStack(alignment: .leading, spacing: 24) {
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
                VStack(alignment: .leading, spacing: 4) {
                    Label(mac, systemImage: "laptopcomputer")
                        .font(.headline)
                        .accessibilityIdentifier("mac")
                    Text(
                        r.items.count == 1
                            ? "Use this secret?" : "Use these \(r.items.count) secrets?"
                    )
                    .font(.title.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                }
                items
                VStack(alignment: .leading, spacing: 16) {
                    fact("Project", r.project ?? "none")
                    fact("Process", r.process)
                }
                Text(
                    "Names are verified by this phone. Project and process are what the Mac reports. Values stay on the Mac."
                )
                .font(.footnote).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } actions: {
            allowFor
            TimelineView(.periodic(from: .now, by: 1)) { t in
                VStack(spacing: 12) {
                    timeLeft(at: t.date)
                    Button("Approve with Face ID", systemImage: "faceid") { act(ttl) }
                        .buttonStyle(PrimaryButton())
                        .accessibilityIdentifier("approve")
                        .disabled(r.isExpired)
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
    }

    private var items: some View {
        VStack(alignment: .leading, spacing: 14) {
            ForEach(waiting.request.items, id: \.name) { i in
                VStack(alignment: .leading, spacing: 4) {
                    Text(i.name).font(.body.weight(.semibold).monospaced())
                    if i.once || i.confirm {
                        Label("Needs approval every time", systemImage: "exclamationmark.shield")
                            .font(.footnote).foregroundStyle(.orange)
                    }
                }
            }
        }
        .panel()
    }

    private func fact(_ name: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(name).font(.footnote).foregroundStyle(.secondary)
            Text(value)
        }
        .accessibilityElement(children: .combine)
    }

    /// Label and value on one line, or stacked when the text is very large.
    private func row<V: View>(_ name: String, @ViewBuilder _ value: () -> V) -> some View {
        let stacked = textSize.isAccessibilitySize
        let layout =
            stacked
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2)) : AnyLayout(HStackLayout())
        return layout {
            Text(name)
            if !stacked { Spacer() }
            value().fixedSize()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var allowFor: some View {
        row("Allow for") {
            if waiting.request.maxTtl == 0 {
                Text(windowText(0)).fontWeight(.medium)
            } else {
                Picker("Allow for", selection: $ttl) {
                    ForEach(choices, id: \.self) { Text(windowText($0)).tag($0) }
                }
                .labelsHidden()
                .padding(textSize.isAccessibilitySize ? .leading : .trailing, -12)  // the menu's own inset
                .accessibilityIdentifier("duration")
            }
        }
        .frame(minHeight: 44)
    }

    private func timeLeft(at now: Date) -> some View {
        // Clamped: the number comes from the Mac.
        let s = Int(min(max(Double(waiting.request.expires) - now.timeIntervalSince1970, 0), 86400))
        return row("Time left") {
            Text(s == 0 ? "expired" : String(format: "%d:%02d", s / 60, s % 60))
                .fontWeight(.medium).monospacedDigit()
                .foregroundStyle(s == 0 ? .red : s < 60 ? .orange : .primary)
        }
        .frame(minHeight: 32)
        .padding(.bottom, 8)
        .accessibilityElement(children: .combine)
    }

    private func act(_ ttl: UInt32?) {
        busy = true
        Task {
            await answer(waiting, ttl)
            busy = false
        }
    }
}
