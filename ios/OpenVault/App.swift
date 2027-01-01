import LocalAuthentication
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

    private func share(_ e: Enrollment) {
        MacNames.set(
            e.title(among: macs), pushKey: PushOutcome.key(pairing: e.pairing.key),
            tag: e.pairing.tag)
    }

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
        HistoryStore.shared.change { $0.remove(e.id) }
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
    case invalid
    /// This request is over: answered here or elsewhere, expired or cancelled. What became
    /// of it is looked up when it is shown, because the Mac may say so a moment later.
    case over(request: String, mac: String)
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
    /// The last request that the owner denied after it had ended.
    @State private var lateDenial: String?
    /// A refresh that was already under way must not bring these back.
    @State private var answered: Set<String> = []
    @State private var notice: Notice?
    /// Macs whose last answer had a request that is not valid.
    @State private var invalid: Set<String> = []
    @State private var managing = false
    @State private var browsing = false
    /// Macs that do not keep a history, and those that should be asked for it.
    @State private var old: Set<String> = []
    @State private var asked: Set<String> = []
    /// Polls in a row that a Mac with an open request did not answer.
    @State private var missed: [String: Int] = [:]
    /// Polls without an answer from the Mac since a notification was tapped.
    @State private var silent = 0
    private var push: Push { .shared }
    private var history: HistoryStore { .shared }

    var body: some View {
        Group {
            if let tap = push.opened, let mac = target, known(tap.request, mac) {
                // The push itself said how it ended, or it is in the history already.
                over(tap.request, mac.id)
            } else if push.opened != nil {
                // Never show another or an old request in place of the one that was tapped.
                searching.frame(maxWidth: .infinity, maxHeight: .infinity).padding(24)
            } else if let i = waiting.firstIndex(where: { $0.id == current }) {
                RequestView(
                    waiting: waiting[i], mac: name(waiting[i].mac), position: (i + 1, waiting.count),
                    warning: warning(for: waiting[i].id), next: next, answer: answer
                )
                .id(waiting[i].id)
            } else if case .over(let request, let mac) = notice {
                over(request, mac)
            } else {
                idle.frame(maxWidth: .infinity, maxHeight: .infinity).padding(24)
            }
        }
        .navigationTitle("OpenVault")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("History", systemImage: "clock.arrow.circlepath") { browsing = true }
                    .accessibilityIdentifier("history")
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Macs", systemImage: "laptopcomputer") { managing = true }
            }
        }
        .sheet(isPresented: $browsing) {
            HistoryView(
                store: history, macs: macs.map { ($0.id, $0.title(among: macs)) }, old: old)
        }
        .sheet(isPresented: $managing) {
            MacsView(macs: macs, add: add, rename: rename, remove: remove)
        }
        .onChange(of: push.opened) { silent = 0 }
        // Ask every Mac again, so that the list is as new as it looks.
        .onChange(of: browsing) { if browsing { asked = [] } }
        .onChange(of: macs.map(\.id)) {
            let known = Set(macs.map(\.id))
            waiting.removeAll { !known.contains($0.mac) }
            invalid.formIntersection(known)
        }
        // Each Mac is asked on its own, so one that is away does not hold up another.
        .task(id: Poll(phase: phase, macs: macs.map { $0.id + $0.pairing.key })) {
            // An old result or request says nothing about now.
            if phase == .background {
                if case .over = notice { notice = nil }
                waiting = []
                invalid = []
                asked = []
                missed = [:]
                // Not a fresh one: the app may be starting because of that tap.
                if silent >= 3 { push.opened = nil }
            }
            if phase == .active {
                history.load()
                // On its own: iOS may take its time here, and a request must not wait for that.
                Task {
                    await push.collect()
                    if push.address == nil { await push.registerIfAllowed() }
                }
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
        macs.first { $0.id == id }?.title(among: macs) ?? String(localized: "Removed Mac")
    }

    /// The Mac of the tapped notification, if it says one.
    private var target: Enrollment? {
        macs.first { $0.pairing.tag == push.opened?.mac }
    }

    @ViewBuilder private var idle: some View {
        switch notice {
        case nil, .over:
            VStack(spacing: 40) {
                Spacer(minLength: 0)
                Status(
                    title: String(localized: "Nothing to approve"),
                    detail: String(
                        localized: "Requests appear here while this app is open. Tailscale must be on.")
                ) { Mark().aspectRatio(1, contentMode: .fit) }
                Spacer(minLength: 0)
                recent
            }
        case .invalid:
            Status(title: String(localized: "Invalid request"), detail: invalidText) {
                symbol("exclamationmark.circle", .orange)
            }
        case .failed(let text, _):
            Status(title: String(localized: "Not approved"), detail: text) {
                symbol("exclamationmark.circle", .orange)
            }
        }
    }

    /// The last answers, so that "nothing to approve" also says why.
    @ViewBuilder private var recent: some View {
        let last = history.book.entries.prefix(3)
        if !last.isEmpty {
            VStack(alignment: .leading, spacing: 14) {
                Text("Recent").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(last) { e in
                    EventRow(event: e.event, mac: macs.count > 1 ? name(e.mac) : nil)
                }
            }
            .panel()
            .contentShape(.rect)
            .onTapGesture { browsing = true }
            .accessibilityAddTraits(.isButton)
        }
    }

    private func known(_ request: String, _ mac: Enrollment) -> Bool {
        !waiting.contains { $0.mac == mac.id && $0.request.id == request }
            && (history.book.find(request, on: mac.id) != nil || outcome(request, mac.id) != nil)
    }

    private func outcome(_ request: String, _ mac: String) -> PushOutcome? {
        macs.first { $0.id == mac }.flatMap {
            PushOutcome.open(
                push.outcomes[request], request: request,
                key: PushOutcome.key(pairing: $0.pairing.key))
        }
    }

    private func over(_ request: String, _ mac: String) -> some View {
        HandledView(
            event: history.book.find(request, on: mac), outcome: outcome(request, mac),
            mac: name(mac), lateDenial: lateDenial == request
        ) {
            if push.opened?.request == request { push.opened = nil }
            notice = nil
        }
    }

    @ViewBuilder private var searching: some View {
        let who = target.map { name($0.id) } ?? String(localized: "Your Mac")
        if silent < 3 {
            ProgressView("Asking \(who)…")
        } else {
            VStack(spacing: 32) {
                Status(
                    title: String(localized: "\(who) cannot be reached"),
                    detail: String(
                        localized: "Nothing was approved from this iPhone. The request may be over already, or Tailscale is off. Still trying.")
                ) { symbol("wifi.slash", .secondary) }
                Button("Close") { push.opened = nil }.buttonStyle(SecondaryButton())
            }
        }
    }

    private func symbol(_ name: String, _ color: Color) -> some View {
        Image(systemName: name).font(.system(size: 64, weight: .thin)).foregroundStyle(color)
    }

    private var invalidText: String {
        let who = invalid.map(name).sorted().joined(separator: ", ")
        return String(
            localized: "\(who.isEmpty ? String(localized: "Your Mac") : who) sent a request that is not valid. It cannot be approved.")
    }

    private func warning(for id: String) -> String? {
        if case .failed(let text, let request) = notice, request == id { return text }
        if !invalid.isEmpty { return invalidText }
        switch notice {
        case .over(let request, let mac):
            let event = history.book.find(request, on: mac)
            if event?.mine == true { return nil }
            let title = event?.title ?? outcome(request, mac)?.title
            return String(
                localized: "\(title ?? String(localized: "No longer waiting")). This is another request.")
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
            notice = .over(request: push.opened?.request ?? "", mac: "")
            push.opened = nil
        }
        // The Mac only listens while something is waiting and for a while after that, so no
        // answer means that there is nothing to do.
        var ask: [String: Any] = ["op": "pending"]
        ask["push"] = push.address
        let opened = push.opened
        if wantsHistory(mac) {
            ask["since"] = history.book.since(mac.id, now: HistoryStore.now)
        }
        let r = try? await Transport.call(ask, mac.pairing)
        // The app was suspended meanwhile: this answer may be old.
        if Task.isCancelled { return }
        let mine = waiting.filter { $0.mac == mac.id }
        if r == nil, !mine.isEmpty, missed[mac.id, default: 0] < 2 {
            // One lost answer does not take the request off the screen.
            missed[mac.id, default: 0] += 1
            return
        }
        missed[mac.id] = 0
        if let r, ask["since"] != nil { learn(r, from: mac.id) }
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
        let shown = current
        show(list)
        if let gone = mine.first(where: { $0.id == shown }), !list.contains(where: { $0.id == shown }),
            !answered.contains(gone.id)
        {
            // It was on screen and somebody or something else ended it: say so.
            notice = .over(request: gone.request.id, mac: mac.id)
        }
        // How those ended, and what else happened.
        if mine.count != fresh.count { asked.remove(mac.id) }
        if fresh.contains(where: { !before.contains($0.id) }) { browsing = false }
        if valid.count < texts.count {
            invalid.insert(mac.id)
            if waiting.isEmpty { notice = .invalid }
        } else {
            invalid.remove(mac.id)
            switch notice {
            case .invalid:
                if !waiting.isEmpty { notice = nil }
            case .failed, .over:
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
                if notice != .invalid { notice = .over(request: tap.request, mac: mac.id) }
                push.opened = nil
            }
        }
        // Only a Mac that saved the pairing can answer under it.
        if r != nil { answeredBy(mac, r?["name"] as? String) }
        if r?["push"] as? Bool == true, push.address == nil { await push.enable() }
    }

    /// Once after the app was opened and after every change, and until the Mac has said
    /// how the request on screen ended. Not with every poll.
    private func wantsHistory(_ mac: Enrollment) -> Bool {
        if !asked.contains(mac.id) { return true }
        if old.contains(mac.id) { return false }
        guard case .over(let request, mac.id) = notice else { return false }
        return history.book.find(request, on: mac.id) == nil
    }

    /// A Mac's answer to a question with `since`.
    private func learn(_ r: [String: Any], from mac: String) {
        let now = HistoryStore.now
        if let events = HistoryEvent.parse(r, now: now) {
            history.change { $0.merge(events, from: mac, now: now) }
            old.remove(mac)
        } else {
            old.insert(mac)
        }
        asked.insert(mac)
    }

    private func answer(_ w: Waiting, _ ttl: UInt32?) async {
        guard let mac = macs.first(where: { $0.id == w.mac }) else { return }
        let msg: [String: Any]
        do {
            if let ttl {
                let names = w.request.items.map(\.name).joined(separator: ", ")
                msg = try await mac.approve(
                    w.request, text: w.text, ttl: ttl,
                    reason: String(
                        localized: "Approve \(names) on \(name(mac.id)). \(windowText(UInt64(ttl)))."))
            } else {
                msg = ["op": "deny", "id": w.request.id]
            }
        } catch {
            // Ended meanwhile: how is on screen already, and matters more.
            guard waiting.contains(where: { $0.id == w.id }) else { return }
            notice = .failed(
                String(localized: "Not approved on \(name(mac.id)).") + " " + Self.reason(error),
                request: w.id)
            return
        }
        func gone(surely: Bool = true) {
            if surely { answered.insert(w.id) }
            show(waiting.filter { $0.id != w.id })
        }
        do {
            switch try await Transport.answer(
                msg, mac.pairing, since: history.book.since(mac.id, now: HistoryStore.now))
            {
            case .accepted:
                gone()
                let now = HistoryStore.now
                let event = HistoryEvent(
                    id: w.request.id, result: ttl == nil ? "denied" : "approved", how: "iphone",
                    ttl: ttl.map(UInt64.init), items: w.request.items.map(\.name),
                    app: w.request.app, dir: w.request.project ?? w.request.command?.dir,
                    program: w.request.command?.argv.first.map {
                        String(($0.split(separator: "/").last ?? "").prefix(40))
                    },
                    asked: now, at: now)
                history.change { $0.answered(event, to: mac.id, now: now) }
                asked.remove(mac.id)
                notice = .over(request: w.request.id, mac: mac.id)
            case .late(let news):
                // Without news it comes back if it is still waiting after all.
                gone(surely: news != nil)
                if ttl == nil { lateDenial = w.request.id }
                // If the Mac has not written down yet how it ended, refresh asks again.
                if let news { learn(news, from: mac.id) }
                notice = .over(request: w.request.id, mac: mac.id)
            case .refused(let error):
                // The Mac's own words are English: on a line of their own.
                let why = error.map { "\n" + Shown.visible($0) } ?? ""
                notice = .failed(
                    String(localized: "\(name(mac.id)) did not accept the answer.") + why,
                    request: w.id)
            }
        } catch {
            guard waiting.contains(where: { $0.id == w.id }) else { return }
            // It may have arrived all the same. The next poll tells.
            notice = .failed(
                String(localized: "\(name(mac.id)) did not confirm the answer.") + " "
                    + Self.reason(error), request: w.id)
        }
    }

    private static func reason(_ e: Error) -> String {
        e is ProtocolError || e is LAError
            ? e.localizedDescription
            : String(localized: "The Mac cannot be reached. Is Tailscale on?")
    }
}
