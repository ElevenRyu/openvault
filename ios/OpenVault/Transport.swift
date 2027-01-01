// One sealed line out, one sealed line back, over TCP to the Mac's tailnet address.

import Foundation
import Network

enum Transport {
    static func call(_ msg: [String: Any], _ p: Pairing) async throws -> [String: Any] {
        guard let c = p.addr.lastIndex(of: ":"),
            let port = NWEndpoint.Port(String(p.addr[p.addr.index(after: c)...]))
        else { throw ProtocolError(String(localized: "Bad address.")) }
        let host = p.addr[..<c].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let conn = NWConnection(host: .init(host), port: port, using: .tcp)
        let line = try Wire.seal(msg, p) + "\n"
        let answer = try await exchange(conn, Data(line.utf8))
        return try Wire.open(answer, p)
    }

    /// What the Mac made of an answer.
    enum Answered {
        case accepted
        /// It came too late: the request had ended already. `news` is the Mac's answer to
        /// the question how, nil if it did not reply any more.
        case late(news: [String: Any]?)
        /// The request still waits.
        case refused(String?)
    }

    /// Send an approval or a denial. If the Mac refuses it, that alone says nothing about
    /// the request, which somebody may have approved at the Mac meanwhile. So ask.
    static func answer(_ msg: [String: Any], _ p: Pairing, since: UInt64) async throws -> Answered {
        let r = try await call(msg, p)
        if r["ok"] as? Bool == true { return .accepted }
        guard let news = try? await call(["op": "pending", "since": since], p) else {
            return .late(news: nil)
        }
        let waits = (news["requests"] as? [String] ?? []).contains {
            (try? ApprovalRequest.parse($0, for: p))?.id == msg["id"] as? String
        }
        return waits ? .refused(r["error"] as? String) : .late(news: news)
    }

    private static func exchange(_ conn: NWConnection, _ out: Data) async throws -> String {
        let queue = DispatchQueue(label: "openvault.transport")
        return try await withCheckedThrowingContinuation { cont in
            var done = false  // only touched on `queue`
            var buf = Data()
            func finish(_ r: Result<String, Error>) {
                guard !done else { return }
                done = true
                conn.cancel()
                cont.resume(with: r)
            }
            func read() {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, end, err in
                    if let d { buf.append(d) }
                    if let n = buf.firstIndex(of: 10) {
                        finish(.success(String(decoding: buf[..<n], as: UTF8.self)))
                    } else if let err {
                        finish(.failure(err))
                    } else if end || buf.count > 4 << 20 {
                        finish(.failure(ProtocolError(String(localized: "The Mac did not answer."))))
                    } else {
                        read()
                    }
                }
            }
            conn.stateUpdateHandler = { s in
                switch s {
                case .ready:
                    conn.send(content: out, completion: .contentProcessed { e in
                        if let e { finish(.failure(e)) } else { read() }
                    })
                // `waiting` covers "refused": nothing is listening right now.
                case .waiting(let e), .failed(let e): finish(.failure(e))
                default: break
                }
            }
            queue.asyncAfter(deadline: .now() + 8) {
                finish(.failure(ProtocolError(String(localized: "The Mac did not answer in time."))))
            }
            conn.start(queue: queue)
        }
    }
}
