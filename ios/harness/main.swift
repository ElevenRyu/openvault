// Test only: drives the app's protocol code with software keys on a Mac.
// Usage: harness '<pairing text>', then commands on stdin, one answer line each:
//   pair | push PROFILE_FILE | approve TTL | deny | lie NAME | show | outcome ID SEALED
//   history | check

import CryptoKit
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)
let pairing = try Pairing.parse(CommandLine.arguments[1])
let signKey = P256.Signing.PrivateKey()
let sealKey = P256.KeyAgreement.PrivateKey()

var book = HistoryBook()

/// The parts of the app that need no Mac. Says "ok" or what is wrong.
func check() -> String {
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
    let long = Shown.brief(String(repeating: "x", count: 500))
    same(long.head.count + long.tail.count + long.hidden, 500)
    same(Shown.brief("short"), Shown.Brief(head: "short", tail: "", hidden: 0))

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
