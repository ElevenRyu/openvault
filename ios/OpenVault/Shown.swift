// Text from a Mac, made fit to be read before a decision: nothing invisible, nothing
// left out without saying so.

import Foundation

enum Shown {
    /// Control, direction and other invisible characters become visible marks, so text
    /// cannot look like something it is not.
    static func visible(_ s: String) -> String {
        var out = ""
        for u in s.unicodeScalars {
            if isHidden(u) {
                out += "⟨" + name(u) + "⟩"
            } else {
                out.unicodeScalars.append(u)
            }
        }
        return out
    }

    static func hasHidden(_ s: String) -> Bool { s.unicodeScalars.contains(where: isHidden) }

    private static func isHidden(_ u: Unicode.Scalar) -> Bool {
        switch u.properties.generalCategory {
        case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned,
            .surrogate:
            return true
        // Spaces that are not the ordinary one.
        case .spaceSeparator: return u != " "
        default: return u.properties.isDefaultIgnorableCodePoint || u == "\u{2800}"
        }
    }

    private static func name(_ u: Unicode.Scalar) -> String {
        switch u {
        case "\n": return "⏎"
        case "\t": return "⇥"
        default: return "U+" + String(format: "%04X", u.value)
        }
    }

    /// The command as one would type it: arguments with spaces or signs that a shell
    /// treats specially are quoted, so that their limits can be seen.
    static func command(_ argv: [String]) -> String {
        argv.map { a in
            let plain = a.utf8.allSatisfy {
                (97...122).contains($0) || (65...90).contains($0) || (48...57).contains($0)
                    || "._-/:=@%+,".utf8.contains($0)
            }
            if plain && !a.isEmpty { return a }
            return "'" + visible(a).replacingOccurrences(of: "'", with: "'\\''") + "'"
        }.joined(separator: " ")
    }

    /// For the first screen: all of it, or its beginning and end and how much is missing.
    struct Brief: Equatable {
        let head: String
        let tail: String
        let hidden: Int
    }

    static func brief(_ s: String, limit: Int = 200) -> Brief {
        let c = Array(s)
        guard c.count > limit else { return Brief(head: s, tail: "", hidden: 0) }
        let end = limit / 4
        let start = limit - end
        return Brief(
            head: String(c[..<start]), tail: String(c[(c.count - end)...]),
            hidden: c.count - start - end)
    }

    /// The last part of a path.
    static func folder(_ path: String) -> String {
        let last = path.split(separator: "/").last.map(String.init) ?? path
        return visible(last)
    }
}
