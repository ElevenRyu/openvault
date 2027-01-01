// Test only: drives the app's protocol code with software keys on a Mac.
// Usage: harness '<pairing text>', then commands on stdin, one answer line each:
//   pair | push PROFILE_FILE | approve TTL | deny | lie NAME | show | outcome ID SEALED
//   history | check | hold | answer TTL | answer deny   (`answer`: what `hold` got)

import CoreText
import CryptoKit
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)
let pairing = try Pairing.parse(CommandLine.arguments[1])
let signKey = P256.Signing.PrivateKey()
let sealKey = P256.KeyAgreement.PrivateKey()

var book = HistoryBook()

var held = ""

/// Draws the text and tells whether every character stands right of the one before.
func inOrder(_ s: String) -> Bool {
    let font = CTFontCreateWithName("Menlo" as CFString, 12, nil)
    let text = NSAttributedString(string: s, attributes: [.init(kCTFontAttributeName as String): font])
    var at: [(x: CGFloat, index: CFIndex)] = []
    for run in CTLineGetGlyphRuns(CTLineCreateWithAttributedString(text)) as! [CTRun] {
        let n = CTRunGetGlyphCount(run)
        var x = [CGPoint](repeating: .zero, count: n)
        var i = [CFIndex](repeating: 0, count: n)
        CTRunGetPositions(run, CFRange(), &x)
        CTRunGetStringIndices(run, CFRange(), &i)
        at += zip(x, i).map { ($0.x, $1) }
    }
    let order = at.sorted { $0.x < $1.x }.map(\.index)
    return order == order.sorted()
}

/// A history file that cannot be read for a while, as on a locked phone.
@MainActor func checkStore() throws -> Bool {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    func readable(_ yes: Bool) throws {
        try FileManager.default.setAttributes(
            [.posixPermissions: yes ? 0o600 : 0], ofItemAtPath: file.path)
    }
    func add(_ id: String, _ s: HistoryStore) {
        let now = HistoryStore.now
        let e = HistoryEvent(id: id, result: "denied", how: "iphone", items: ["a/b"], asked: now, at: now)
        s.change { $0.answered(e, to: "mac", now: now) }
    }
    add("first", HistoryStore(file: file))
    try readable(false)
    let s = HistoryStore(file: file)
    add("second", s)
    try readable(true)
    let untouched = HistoryStore(file: file).book.entries.map(\.event.id) == ["first"]
    s.load()
    let both = [s, HistoryStore(file: file)].allSatisfy {
        Set($0.book.entries.map(\.event.id)) == ["first", "second"]
            && $0.book.entries.allSatisfy { $0.event.mine == true }
    }
    return untouched && both
}

/// The parts of the app that need no Mac. Says "ok" or what is wrong.
@MainActor func check() -> String {
    var wrong: [String] = []
    func same<T: Equatable>(_ a: T, _ b: T, _ line: Int = #line) {
        if a != b { wrong.append("line \(line): \(a) is not \(b)") }
    }
    // Nothing invisible and nothing cut without a mark.
    same(Shown.command(["sh", "-c", "a b; c", ""]), "sh -c 'a b; c' ''")
    same(Shown.command(["it's"]), "'it'\\''s'")
    same(Shown.visible("a\u{202E}b\n\u{200B}\u{00A0}"), "a⟨U+202E⟩b⟨⏎⟩⟨U+200B⟩⟨U+00A0⟩")
    same(Shown.visible("한글 é 🙂"), "한글 é 🙂")
    same(Shown.hasHidden("npm run deploy"), false)
    let long = Shown.brief([String(repeating: "x", count: 500)])
    same(long.head.count + long.tail.count + long.hidden, 500)
    same(Shown.brief(["short"]), Shown.Brief(head: "short", tail: "", hidden: 0))
    // Hebrew and Arabic letters and digits turn nothing around, whole or shortened.
    for letters in ["\u{05D0}\u{05D1}", "\u{0627}\u{0628}", "\u{0661}-\u{0662}"] {
        let url = "https://good.example/\(letters)/123/\(letters)/evil.example?x=1"
        same(inOrder(url), false)
        same(inOrder(Shown.visible(url)), true)
        same(inOrder(Shown.command(["curl", url, "-v"])), true)
        same(inOrder(Shown.path("/a/\(letters)/123/\(letters)").parents), true)
        let b = Shown.brief(["curl", String(repeating: url, count: 9)])
        same(b.hidden > 0 && inOrder(b.head) && inOrder(b.tail), true)
        same(Shown.hasRightToLeft(url), true)
    }
    same(Shown.hasRightToLeft("npm 한글 é 🙂"), false)
    // Lookalike projects do not look alike.
    same(Shown.path("/v2/evil/website"), Shown.Path(parents: "/v2/evil/", name: "website", hidden: 0))
    same(Shown.path("/a b/web "), Shown.Path(parents: "/a b/", name: "web⟨␣⟩", hidden: 0))
    let deep = "/" + String(repeating: "x", count: 300) + "/website"
    same(Shown.path(deep).hidden, 149)
    same(Shown.path(deep).parents.contains("⟨+149⟩"), true)
    same((try? checkStore()) == true, true)

    let day: UInt64 = 86400
    let now = 1000 * day
    func event(_ id: String, _ at: UInt64, _ result: String = "approved", _ how: String? = nil)
        -> HistoryEvent
    { HistoryEvent(id: id, result: result, how: how, items: ["a/b"], asked: at, at: at) }
    var b = HistoryBook()
    same(b.since("one", now: now), now - 90 * day)
    // Two Macs, newest first; twice is once; the old goes.
    b.merge([event("x", now - 50), event("old", now - 91 * day)], from: "one", now: now)
    b.merge([event("y", now - 20), event("y", now - 20)], from: "two", now: now)
    b.merge([event("x", now - 50)], from: "one", now: now)
    same(b.entries.map(\.id), ["two/y", "one/x"])
    same(b.since("one", now: now), now - 50 - 3600)
    // Our own answer stays ours when the Mac confirms it, but the Mac has the last word.
    b.answered(event("p", now, "approved", "iphone"), to: "one", now: now)
    b.merge([event("p", now, "approved", "iphone")], from: "one", now: now)
    same(b.find("p", on: "one")?.mine, true)
    b.merge([event("p", now, "approved", "touch-id")], from: "one", now: now)
    same(b.find("p", on: "one")?.mine, nil)
    same(b.find("p", on: "two"), nil)
    // What was cleared does not come back with the next answer.
    b.clear(now: now)
    b.merge([event("x", now - 50)], from: "one", now: now)
    same(b.entries.count, 0)
    same(b.since("one", now: now), now + 1)
    b.remove("one")
    same(b.macs.keys.sorted(), ["two"])

    // A Mac cannot claim that this phone answered, and nonsense is left out.
    let good: [String: Any] = [
        "id": "1", "result": "denied", "items": ["a/b"], "asked": 1, "at": 2, "mine": true,
    ]
    var bad = good
    bad["result"] = "won"
    var odd = good
    odd["items"] = ["a\u{202E}b"]
    let parsed = HistoryEvent.parse(["events": [good, bad, odd, 7]], now: now)
    same(parsed?.count, 1)
    same(parsed?.first?.mine, nil)
    same(HistoryEvent.parse(["ok": true], now: now), nil)
    return wrong.isEmpty ? "ok" : wrong.joined(separator: "; ")
}

func next() async throws -> String {
    for _ in 0..<200 {
        if let r = try? await Transport.call(["op": "pending"], pairing),
            let text = (r["requests"] as? [String])?.first
        {
            return text
        }
        try await Task.sleep(nanoseconds: 50_000_000)
    }
    throw ProtocolError("no request")
}

@MainActor func run(_ cmd: [String]) async throws -> String {
    if cmd[0] == "tag" { return pairing.tag }
    if cmd[0] == "name" { return Pairing.label(pairing.name) ?? "" }
    if cmd[0] == "pair" {
        let (s, k) = (signKey.publicKey.x963Representation, sealKey.publicKey.x963Representation)
        let r = try await Transport.call(
            ["op": "pair", "device": "Swift phone", "sign_pk": s.hex, "seal_pk": k.hex], pairing)
        guard r["ok"] as? Bool == true else { throw ProtocolError("\(r)") }
        return pairing.code(signKey: s, sealKey: k)
    }
    if cmd[0] == "push" {
        let address = Wire.pushAddress(
            token: Data([0xab, 0x01]), topic: "io.example.app",
            profile: FileManager.default.contents(atPath: cmd[1]))
        _ = try await next()
        let r = try await Transport.call(["op": "pending", "push": address], pairing)
        return r["ok"] as? Bool == true ? "ok" : "refused"
    }
    if cmd[0] == "outcome" {
        let key = PushOutcome.key(pairing: pairing.key)
        let o = PushOutcome.open(cmd[2], request: cmd[1], key: key)
        return o.map { "\($0.result) \($0.how ?? "-") \($0.ttl ?? 0)" } ?? "nothing"
    }
    if cmd[0] == "history" {
        let now = UInt64(Date().timeIntervalSince1970)
        let since = book.since("mac", now: now)
        let r = try await Transport.call(["op": "pending", "since": since], pairing)
        guard let events = HistoryEvent.parse(r, now: now) else { return "none kept" }
        book.merge(events, from: "mac", now: now)
        return book.entries.map { "\($0.event.result):\($0.event.how ?? "-")" }.joined(separator: " ")
    }
    if cmd[0] == "check" { return check() }
    if cmd[0] == "hold" {
        held = try await next()
        return try ApprovalRequest.parse(held, for: pairing).id
    }
    if cmd[0] == "answer" {
        let r = try ApprovalRequest.parse(held, for: pairing)
        let msg: [String: Any] =
            cmd[1] == "deny"
            ? ["op": "deny", "id": r.id]
            : try Wire.approve(
                r, text: held, ttl: UInt32(cmd[1])!, vault: pairing.vault, sealKey: sealKey,
                sign: { try signKey.signature(for: $0).rawRepresentation })
        switch try await Transport.answer(msg, pairing, since: book.since("mac", now: HistoryStore.now)) {
        case .accepted: return "accepted"
        case .refused(let why): return "refused: \(why ?? "")"
        case .late(let news):
            let now = HistoryStore.now
            book.merge(HistoryEvent.parse(news ?? [:], now: now) ?? [], from: "mac", now: now)
            return "late: \(book.find(r.id, on: "mac")?.title ?? "?")"
        }
    }
    var text = try await next()
    if cmd[0] == "show" {
        let r = try ApprovalRequest.parse(text, for: pairing)
        return "\(Shown.command(r.command?.argv ?? [])) | \(r.reason ?? "") | \(r.items[0].note ?? "")"
    }
    if cmd[0] == "lie" {
        let name = try ApprovalRequest.parse(text, for: pairing).items[0].name
        text = text.replacingOccurrences(of: "\"\(name)\"", with: "\"\(cmd[1])\"")
    }
    let r = try ApprovalRequest.parse(text, for: pairing)
    let msg: [String: Any] =
        cmd[0] == "deny"
        ? ["op": "deny", "id": r.id]
        : try Wire.approve(
            r, text: text, ttl: cmd[0] == "lie" ? 0 : UInt32(cmd[1])!, vault: pairing.vault,
            sealKey: sealKey, sign: { try signKey.signature(for: $0).rawRepresentation })
    let a = try await Transport.call(msg, pairing)
    return a["ok"] as? Bool == true ? "ok" : "refused: \(a["error"] ?? "")"
}

while let line = readLine() {
    do { print(try await run(line.split(separator: " ").map(String.init))) } catch {
        print("error: \(error.localizedDescription)")
    }
}
