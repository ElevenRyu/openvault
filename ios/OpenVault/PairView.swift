import AVFoundation
import SwiftUI

struct PairView: View {
    let done: (Enrollment) -> Void
    @State private var scanning = false
    @State private var pasted = ""
    @State private var error: String?
    @State private var candidate: (Enrollment, String)?

    var body: some View {
        Form {
            if let (enrollment, code) = candidate {
                Section("Compare with your Mac") {
                    Text(code).font(.title2.monospaced().bold())
                        .accessibilityIdentifier("code")
                    Button("The codes are the same") {
                        do {
                            try enrollment.save()
                            done(enrollment)
                        } catch { fail(error) }
                    }
                    Button("Different — cancel", role: .destructive) { candidate = nil }
                }
            } else {
                Section {
                    Button("Scan the code", systemImage: "qrcode.viewfinder") { scanning = true }
                } footer: {
                    Text(
                        "Turn on Tailscale, then run “openvault phone enroll” in Terminal on your Mac."
                    )
                }
                Section("Or paste the pairing text") {
                    TextField("{\"v\":1,…}", text: $pasted)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .keyboardType(.asciiCapable)
                        .accessibilityIdentifier("paste")
                    Button("Pair") { pair(pasted) }.disabled(pasted.isEmpty)
                }
            }
            if let error { Section { Text(error).foregroundStyle(.red) } }
        }
        .navigationTitle("Pair with your Mac")
        .sheet(isPresented: $scanning) {
            Scanner { text in
                scanning = false
                pair(text)
            }
            .ignoresSafeArea()
        }
    }

    private func fail(_ e: Error) { error = e.localizedDescription }

    private func pair(_ text: String) {
        error = nil
        Task {
            do {
                let p = try Pairing.parse(text)
                let k = try PhoneKeys.create()
                let r = try await Transport.call(
                    [
                        "op": "pair", "device": UIDevice.current.name,
                        "sign_pk": k.signPublic.hex, "seal_pk": k.sealPublic.hex,
                    ], p)
                guard r["ok"] as? Bool == true else {
                    throw ProtocolError(r["error"] as? String ?? "The Mac refused.")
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
