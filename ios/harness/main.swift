// Test only: drives the app's protocol code with software keys on a Mac.
// Usage: harness '<pairing text>', then commands on stdin, one answer line each:
//   pair | push PROFILE_FILE | approve TTL | deny | lie NAME

import CryptoKit
import Foundation

setvbuf(stdout, nil, _IOLBF, 0)
let pairing = try Pairing.parse(CommandLine.arguments[1])
let signKey = P256.Signing.PrivateKey()
let sealKey = P256.KeyAgreement.PrivateKey()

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

func run(_ cmd: [String]) async throws -> String {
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
    var text = try await next()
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
