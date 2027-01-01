import AVFoundation
import SwiftUI

struct PairView: View {
    /// The Macs that are paired already. Only the same address is replaced.
    let paired: [Enrollment]
    /// Set on the first screen only: a look at the app without a Mac.
    var demo: (() -> Void)? = nil
    let done: (Enrollment) -> Void
    var cancel: (() -> Void)? = nil
    @State private var scanning = false
    @State private var pasting = false
    @State private var busy = false
    @State private var pasted = ""
    @State private var error: String?
    @State private var candidate: (Enrollment, String)?

    var body: some View {
        Group {
            if let (enrollment, code) = candidate {
                compare(enrollment, code)
            } else {
                start
            }
        }
        .toolbar(.hidden, for: .navigationBar)
        .sheet(isPresented: $scanning) {
            ScanSheet { text in
                scanning = false
                pair(text)
            }
        }
    }

    private var start: some View {
        Page {
            VStack(alignment: .leading, spacing: 24) {
                Mark().frame(width: 56, height: 56).padding(.top, 32).accessibilityHidden(true)
                title(paired.isEmpty ? "Pair with your Mac" : "Add a Mac")
                VStack(alignment: .leading, spacing: 16) {
                    step(1, Text("Turn on Tailscale on both devices."))
                    step(2, Text("In Terminal on your Mac, run"), code: "openvault phone enroll")
                    step(3, Text("Scan the code it shows."))
                }
                Text("OpenVault approves requests from the free openvault tool on your Mac.")
                    .font(.footnote).foregroundStyle(.secondary)
                HStack(spacing: 16) {
                    Link("Get openvault for Mac", destination: Links.project)
                    Link("Privacy policy", destination: Links.privacy)
                }
                .font(.footnote.weight(.medium))
                errorText
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } actions: {
            if pasting {
                TextField("{\"v\":1,…}", text: $pasted)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .keyboardType(.asciiCapable)
                    .accessibilityLabel("Pairing text")
                    .accessibilityIdentifier("paste")
                    .panel()
                    .padding(.bottom, 8)
                Button("Pair") { pair(pasted) }
                    .buttonStyle(PrimaryButton()).disabled(pasted.isEmpty || busy)
                Button("Scan instead") { pasting = false }.buttonStyle(SecondaryButton())
            } else {
                Button("Scan the code", systemImage: "qrcode.viewfinder") { scanning = true }
                    .buttonStyle(PrimaryButton()).disabled(busy)
                Button("Paste pairing text") { pasting = true }.buttonStyle(SecondaryButton())
            }
            if let demo {
                Button("Try the demo", action: demo).buttonStyle(SecondaryButton())
                    .accessibilityIdentifier("demo")
            }
            if let cancel {
                Button("Cancel", action: cancel).buttonStyle(SecondaryButton())
            }
        }
    }

    private func compare(_ enrollment: Enrollment, _ code: String) -> some View {
        Page {
            VStack(alignment: .leading, spacing: 24) {
                Mark().frame(width: 56, height: 56).padding(.top, 32).accessibilityHidden(true)
                title("Compare with your Mac")
                Text("Terminal must show the same code. Type yes there first.")
                    .foregroundStyle(.secondary)
                Text(code).font(.title2.monospaced().bold())
                    .lineLimit(1).minimumScaleFactor(0.4)
                    .accessibilityIdentifier("code")
                    .panel()
                if let old = replaced(by: enrollment) {
                    Text(
                        "This replaces the pairing with \(old.name), which has the same address. The old one stops working here at once, so finish pairing on the Mac."
                    )
                        .font(.subheadline).foregroundStyle(.orange)
                }
                errorText
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } actions: {
            Button("Terminal says it is paired") {
                do {
                    var e = enrollment
                    e.confirmed = false
                    if let old = replaced(by: e) {
                        e.id = old.id
                        e.custom = old.custom
                    }
                    try e.save()
                    done(e)
                } catch { fail(error) }
            }
            .buttonStyle(PrimaryButton())
            Button("Different — cancel", role: .destructive) { candidate = nil }
                .buttonStyle(SecondaryButton())
        }
    }

    private func replaced(by e: Enrollment) -> Enrollment? {
        paired.first { $0.pairing.addr == e.pairing.addr }
    }

    private func title(_ s: LocalizedStringKey) -> some View {
        Text(s).font(.title.weight(.semibold)).accessibilityAddTraits(.isHeader)
    }

    private func step(_ n: Int, _ text: Text, code: String? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text("\(n)").monospacedDigit().foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 4) {
                text
                if let code { Text(code).font(.callout.weight(.semibold).monospaced()) }
            }
        }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private var errorText: some View {
        if let error {
            Label(error, systemImage: "exclamationmark.circle")
                .font(.subheadline).foregroundStyle(.red)
        }
    }

    private func fail(_ e: Error) { error = e.localizedDescription }

    private func pair(_ text: String) {
        error = nil
        busy = true
        Task {
            defer { busy = false }
            do {
                let p = try Pairing.parse(text)
                let k = try PhoneKeys.create()
                let r = try await Transport.call(
                    [
                        "op": "pair", "device": UIDevice.current.name,
                        "sign_pk": k.signPublic.hex, "seal_pk": k.sealPublic.hex,
                    ], p)
                guard r["ok"] as? Bool == true else {
                    throw ProtocolError(r["error"] as? String ?? String(localized: "The Mac refused."))
                }
                candidate = (
                    Enrollment(pairing: p, sign: k.sign, seal: k.seal),
                    p.code(signKey: k.signPublic, sealKey: k.sealPublic)
                )
                pasted = ""
            } catch { fail(error) }
        }
    }
}

struct ScanSheet: View {
    let found: (String) -> Void
    @Environment(\.dismiss) private var dismiss

    private var noCamera: Bool {
        let s = AVCaptureDevice.authorizationStatus(for: .video)
        return s == .denied || s == .restricted || AVCaptureDevice.default(for: .video) == nil
    }

    var body: some View {
        ZStack {
            Scanner(found: found).ignoresSafeArea()
            if !noCamera {
                RoundedRectangle(cornerRadius: 32).stroke(.white, lineWidth: 3)
                    .frame(width: 240, height: 240)
                    .accessibilityHidden(true)
            }
            VStack {
                Spacer()
                Text(
                    noCamera
                        ? "The camera is not available. Allow it in Settings, or paste the pairing text."
                        : "Point the camera at the code on your Mac."
                )
                .font(.subheadline.weight(.medium)).multilineTextAlignment(.center)
                .padding(.horizontal, 16).padding(.vertical, 10)
                .background(.black.opacity(0.6), in: .rect(cornerRadius: 20))
                Button("Cancel") { dismiss() }.buttonStyle(SecondaryButton())
            }
            .padding(24)
        }
        .foregroundStyle(.white)
        .background(.black)
        .environment(\.colorScheme, .dark)
    }
}

struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void
    func makeUIViewController(context: Context) -> ScannerController {
        ScannerController(found: found)
    }
    func updateUIViewController(_: ScannerController, context: Context) {}
}

final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let session = AVCaptureSession()
    private var found: ((String) -> Void)?
    private var preview: AVCaptureVideoPreviewLayer?

    init(found: @escaping (String) -> Void) {
        self.found = found
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        let out = AVCaptureMetadataOutput()
        guard let cam = AVCaptureDevice.default(for: .video),
            let input = try? AVCaptureDeviceInput(device: cam),
            session.canAddInput(input), session.canAddOutput(out)
        else { return }
        session.addInput(input)
        session.addOutput(out)
        out.setMetadataObjectsDelegate(self, queue: .main)
        out.metadataObjectTypes = [.qr]
        let p = AVCaptureVideoPreviewLayer(session: session)
        p.videoGravity = .resizeAspectFill
        view.layer.addSublayer(p)
        preview = p
        let s = session
        DispatchQueue.global().async { s.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        session.stopRunning()
    }

    func metadataOutput(
        _: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
        from _: AVCaptureConnection
    ) {
        guard let s = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue,
            let f = found
        else { return }
        found = nil
        f(s)
    }
}
