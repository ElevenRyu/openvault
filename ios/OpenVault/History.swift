// What became of earlier requests. Each paired Mac keeps its own record
// (src/history.rs) and sends it over the paired channel; this is the phone's copy of
// all of them. Names, programs and folders, never a value or a command's arguments.

import Foundation
import Observation

struct HistoryEvent: Codable, Equatable, Identifiable {
    let id: String
    let result: String
    var how: String? = nil
    var device: String? = nil
    /// Seconds; zero is a single use.
    var ttl: UInt64? = nil
    /// Empty: every secret (`openvault unlock`).
    let items: [String]
    var app: String? = nil
    var dir: String? = nil
    var program: String? = nil
    let asked: UInt64
    let at: UInt64
    /// This phone gave the answer. Never taken from a Mac.
    var mine: Bool? = nil

    var date: Date { Date(timeIntervalSince1970: Double(at)) }
    var title: String { PushOutcome.title(result, how, mine: mine == true) }

    /// The valid ones of a Mac's answer. Nil: this Mac does not keep a history.
    static func parse(_ answer: [String: Any], now: UInt64) -> [HistoryEvent]? {
        guard let list = answer["events"] as? [Any] else { return nil }
        return list.compactMap { one -> HistoryEvent? in
            // Anything but an object would make the line below crash.
            guard one is [String: Any], let d = try? JSONSerialization.data(withJSONObject: one),
                var e = try? JSONDecoder().decode(HistoryEvent.self, from: d),
                ["approved", "denied", "expired", "cancelled"].contains(e.result),
                e.items.allSatisfy(ApprovalRequest.validName), !e.id.isEmpty,
                // A clock that is ahead must not pin an entry to the top for years.
                e.at <= now + 86400
            else { return nil }
            e.mine = nil
            return e
        }
    }
}

/// Keeps what is known, adds what is new, and drops what is old.
struct HistoryBook: Codable, Equatable {
    static let days: UInt64 = 90
    static let most = 500

    struct Page: Codable, Equatable {
        var events: [HistoryEvent] = []
        /// When the Mac last sent its record. Nil: it never did.
        var synced: UInt64?
    }
    /// By the id of the enrollment.
    private(set) var macs: [String: Page] = [:]
    /// The owner deleted everything up to here.
    private(set) var cleared: UInt64 = 0

    /// Ask the Mac for everything from here on. An hour twice, in case of a lost answer.
    func since(_ mac: String, now: UInt64) -> UInt64 {
        let last = macs[mac]?.synced == nil ? nil : macs[mac]?.events.last?.at
        let old = now > Self.days * 86400 ? now - Self.days * 86400 : 0
        return max(cleared + 1, old, last.map { $0 > 3600 ? $0 - 3600 : 0 } ?? 0)
    }

    mutating func merge(_ events: [HistoryEvent], from mac: String, now: UInt64) {
        add(events, mac, now)
        macs[mac, default: Page()].synced = now
    }

    /// An answer that this phone just gave.
    mutating func answered(_ event: HistoryEvent, to mac: String, now: UInt64) {
        var e = event
        e.mine = true
        add([e], mac, now)
    }

    private mutating func add(_ events: [HistoryEvent], _ mac: String, _ now: UInt64) {
        var page = macs[mac, default: Page()]
        for var e in events where e.at > cleared {
            if let i = page.events.firstIndex(where: { $0.id == e.id }) {
                // The Mac's word replaces ours. It cannot know which answers are ours.
                let ours = page.events[i].mine == true && e.how == "iphone"
                e.mine = e.mine == true || ours ? true : nil
                page.events[i] = e
            } else {
                page.events.append(e)
            }
        }
        page.events.sort { $0.at < $1.at }
        page.events.removeAll { $0.at + Self.days * 86400 < now }
        page.events = page.events.suffix(Self.most)
        macs[mac] = page
    }

    mutating func clear(now: UInt64) {
        cleared = now
        for id in macs.keys { macs[id]?.events = [] }
    }

    mutating func remove(_ mac: String) { macs[mac] = nil }

    func find(_ request: String, on mac: String) -> HistoryEvent? {
        macs[mac]?.events.last { $0.id == request }
    }

    struct Entry: Identifiable, Equatable {
        let mac: String
        let event: HistoryEvent
        var id: String { "\(mac)/\(event.id)" }
    }

    /// All Macs together, newest first.
    var entries: [Entry] {
        macs.flatMap { id, page in
            page.events.enumerated().map { (order: $0.offset, entry: Entry(mac: id, event: $0.element)) }
        }
        // Within one second as the Mac wrote them.
        .sorted {
            ($0.entry.event.at, $0.order, $0.entry.mac) > ($1.entry.event.at, $1.order, $1.entry.mac)
        }
        .map(\.entry)
    }
}

@MainActor @Observable final class HistoryStore {
    static let shared = HistoryStore()
    private(set) var book: HistoryBook
    private let file: URL?
    /// What was changed while the file could not be read. Nil once it was: until then
    /// nothing is written, which would replace everything in it.
    private var unsaved: [(inout HistoryBook) -> Void]? = []

    /// Readable only while the phone is unlocked, and not part of a backup.
    init(file: URL? = HistoryStore.place) {
        self.file = file
        book = HistoryBook()
        load()
    }

    /// Again when the app comes to the front: a locked phone does not open the file.
    func load() {
        guard let edits = unsaved else { return }
        var new = HistoryBook()
        if let file {
            do {
                let d = try Data(contentsOf: file)
                // A file that can be read but makes no sense is not worth keeping.
                new = (try? JSONDecoder().decode(HistoryBook.self, from: d)) ?? new
            } catch CocoaError.fileReadNoSuchFile {
            } catch { return }
        }
        edits.forEach { $0(&new) }
        unsaved = nil
        book = new
        if !edits.isEmpty { save() }
    }

    nonisolated static var place: URL? {
        try? FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil,
            create: true
        ).appendingPathComponent("history.json")
    }

    static var now: UInt64 { UInt64(Date().timeIntervalSince1970) }

    func change(_ edit: @escaping (inout HistoryBook) -> Void) {
        load()
        unsaved?.append(edit)
        var new = book
        edit(&new)
        guard new != book else { return }
        book = new
        if unsaved == nil { save() }
    }

    private func save() {
        guard var file, let d = try? JSONEncoder().encode(book) else { return }
        #if os(iOS)
        try? d.write(to: file, options: [.atomic, .completeFileProtection])
        #else
        try? d.write(to: file, options: .atomic)
        #endif
        var v = URLResourceValues()
        v.isExcludedFromBackup = true
        try? file.setResourceValues(v)
    }
}
