// Draws the app icon from the mark in the app. Run in ios/:
//   swiftc -parse-as-library -o /tmp/icon OpenVault/Style.swift harness/icon.swift
//   /tmp/icon OpenVault/Assets.xcassets/AppIcon.appiconset

import AppKit
import SwiftUI

@main
struct Icon {
    static func main() throws {
        let dir = URL(fileURLWithPath: CommandLine.arguments[1])
        // Dark is transparent: iOS puts its own dark background behind it.
        try draw(ink: 0, paper: 1, to: dir.appendingPathComponent("light.png"))
        try draw(ink: 1, paper: nil, to: dir.appendingPathComponent("dark.png"))
        try draw(ink: 1, paper: 0, to: dir.appendingPathComponent("tinted.png"))
    }

    static func draw(ink: CGFloat, paper: CGFloat?, to url: URL) throws {
        let side = 1024
        let alpha: CGImageAlphaInfo = paper == nil ? .premultipliedLast : .noneSkipLast
        let c = CGContext(
            data: nil, width: side, height: side, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: alpha.rawValue)!
        let all = CGRect(x: 0, y: 0, width: side, height: side)
        if let paper {
            c.setFillColor(red: paper, green: paper, blue: paper, alpha: 1)
            c.fill(all)
        }
        c.translateBy(x: 0, y: CGFloat(side))
        c.scaleBy(x: 1, y: -1)
        c.setFillColor(red: ink, green: ink, blue: ink, alpha: 1)
        c.addPath(Mark(lineWidth: 7).path(in: all.insetBy(dx: 192, dy: 192)).cgPath)
        c.fillPath()
        let png = NSBitmapImageRep(cgImage: c.makeImage()!)
        try png.representation(using: .png, properties: [:])!.write(to: url)
    }
}
