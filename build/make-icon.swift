// Renders the TerminalPlus app icon (1024x1024 PNG).
import AppKit
let size: CGFloat = 1024
let img = NSImage(size: NSSize(width: size, height: size))
img.lockFocus()
let ctx = NSGraphicsContext.current!.cgContext
let inset: CGFloat = 100
let rect = CGRect(x: inset, y: inset, width: size - 2*inset, height: size - 2*inset)
let path = CGPath(roundedRect: rect, cornerWidth: 185, cornerHeight: 185, transform: nil)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 30, color: NSColor.black.withAlphaComponent(0.35).cgColor)
ctx.addPath(path); ctx.setFillColor(NSColor.black.cgColor); ctx.fillPath()
ctx.restoreGState()
ctx.saveGState()
ctx.addPath(path); ctx.clip()
let colors = [NSColor(red: 0.13, green: 0.15, blue: 0.24, alpha: 1).cgColor, NSColor(red: 0.07, green: 0.08, blue: 0.12, alpha: 1).cgColor] as CFArray
let grad = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors, locations: [0, 1])!
ctx.drawLinearGradient(grad, start: CGPoint(x: 0, y: size), end: CGPoint(x: 0, y: 0), options: [])
// accent bar
let accent = [NSColor(red: 0.36, green: 0.49, blue: 1, alpha: 1).cgColor, NSColor(red: 0.13, green: 0.78, blue: 0.72, alpha: 1).cgColor] as CFArray
let g2 = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: accent, locations: [0, 1])!
ctx.saveGState()
ctx.clip(to: CGRect(x: inset, y: size - inset - 70, width: size - 2*inset, height: 70))
ctx.drawLinearGradient(g2, start: CGPoint(x: inset, y: 0), end: CGPoint(x: size - inset, y: 0), options: [])
ctx.restoreGState()
// prompt chevron
ctx.setLineCap(.round); ctx.setLineJoin(.round); ctx.setLineWidth(58)
ctx.setStrokeColor(NSColor(red: 0.55, green: 0.66, blue: 1, alpha: 1).cgColor)
ctx.move(to: CGPoint(x: 250, y: 640)); ctx.addLine(to: CGPoint(x: 400, y: 510)); ctx.addLine(to: CGPoint(x: 250, y: 380)); ctx.strokePath()
// underscore
ctx.setStrokeColor(NSColor(white: 0.92, alpha: 1).cgColor)
ctx.move(to: CGPoint(x: 470, y: 370)); ctx.addLine(to: CGPoint(x: 620, y: 370)); ctx.strokePath()
// plus
ctx.setStrokeColor(NSColor(red: 0.2, green: 0.85, blue: 0.76, alpha: 1).cgColor); ctx.setLineWidth(52)
ctx.move(to: CGPoint(x: 735, y: 640)); ctx.addLine(to: CGPoint(x: 735, y: 420)); ctx.strokePath()
ctx.move(to: CGPoint(x: 625, y: 530)); ctx.addLine(to: CGPoint(x: 845, y: 530)); ctx.strokePath()
ctx.restoreGState()
img.unlockFocus()
let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
