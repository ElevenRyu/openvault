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
                    } else if end || buf.count > 1 << 20 {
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
