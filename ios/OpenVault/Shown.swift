// Text from a Mac, made fit to be read before a decision: nothing invisible, nothing
// left out without saying so.

import Foundation

enum Shown {
    /// Control, direction and other invisible characters become visible marks, and every
    /// letter stands where it was typed, so text cannot look like something it is not.
    static func visible(_ s: String) -> String { ordered(marked(s)) }

    private static func marked(_ s: String) -> String {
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

    /// Hebrew and Arabic letters, harmless as such, would also turn around the digits and
    /// signs next to them. An override (the only invisible character ever shown) keeps
    /// everything from left to right.
    private static func ordered(_ s: String) -> String {
        hasRightToLeft(s) ? "\u{202D}" + s + "\u{202C}" : s
    }

    /// The blocks that Unicode keeps for scripts written from right to left.
    static func hasRightToLeft(_ s: String) -> Bool {
        s.unicodeScalars.contains {
            switch $0.value {
            case 0x0590...0x08FF, 0xFB1D...0xFDFF, 0xFE70...0xFEFF, 0x10800...0x10FFF,
                0x1E800...0x1EFFF:
                return true
            default: return false
            }
        }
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
    static func command(_ argv: [String]) -> String { ordered(typed(argv)) }

    private static func typed(_ argv: [String]) -> String {
        argv.map { a in
            let plain = a.utf8.allSatisfy {
                (97...122).contains($0) || (65...90).contains($0) || (48...57).contains($0)
                    || "._-/:=@%+,".utf8.contains($0)
            }
            if plain && !a.isEmpty { return a }
            return "'" + marked(a).replacingOccurrences(of: "'", with: "'\\''") + "'"
        }.joined(separator: " ")
    }

    /// For the first screen: all of it, or its beginning and end and how much is missing.
    struct Brief: Equatable {
        let head: String
        let tail: String
        let hidden: Int
    }

    static func brief(_ argv: [String]) -> Brief { brief(typed(argv), limit: 200) }

    private static func brief(_ s: String, limit: Int) -> Brief {
        let c = Array(s)
        guard c.count > limit else { return Brief(head: ordered(s), tail: "", hidden: 0) }
        let end = limit / 4
        let start = limit - end
        return Brief(
            head: ordered(String(c[..<start])), tail: ordered(String(c[(c.count - end)...])),
            hidden: c.count - start - end)
    }

    /// A whole path for the first screen: two folders with the same name are two
    /// projects. Only a very long one is shortened, and says so like a command.
    struct Path: Equatable {
        /// Everything before the last part, which is the one to stand out.
        let parents: String
        let name: String
        let hidden: Int
    }

    static func path(_ path: String) -> Path {
        let s = spaced(path)
        let b = brief(s, limit: 160)
        if b.hidden > 0 {
            return Path(parents: b.head + "⟨+\(b.hidden)⟩" + b.tail, name: "", hidden: b.hidden)
        }
        let cut = s.lastIndex(of: "/").map { s.index(after: $0) } ?? s.startIndex
        return Path(parents: ordered(String(s[..<cut])), name: ordered(String(s[cut...])), hidden: 0)
    }

    static func wholePath(_ path: String) -> String { ordered(spaced(path)) }

    /// Spaces that nobody would notice in a path, at the edge of a part or in a row.
    private static func spaced(_ path: String) -> String {
        let c = Array(marked(path))
        return c.indices.map { i in
            let edge =
                i == 0 || i == c.count - 1 || "/ ".contains(c[i - 1]) || "/ ".contains(c[i + 1])
            return c[i] == " " && edge ? "⟨␣⟩" : String(c[i])
        }.joined()
    }

    /// The last part of a path, for a list.
    static func folder(_ path: String) -> String {
        let last = path.split(separator: "/").last.map(String.init) ?? path
        return ordered(spaced(last))
    }
}
