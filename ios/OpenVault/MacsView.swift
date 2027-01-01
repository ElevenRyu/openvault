// The paired Macs: add one, give one a name, remove one.

import SwiftUI

struct MacsView: View {
    let macs: [Enrollment]
    let add: (Enrollment) -> Void
    let rename: (String, String?) -> Void
    let remove: (Enrollment) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var adding = false
    @State private var renaming: Enrollment?
    @State private var removing: Enrollment?
    @State private var name = ""

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(macs) { mac in
                        Menu {
                            Button("Rename", systemImage: "pencil") {
                                name = mac.name
                                renaming = mac
                            }
                            Button("Remove", systemImage: "trash", role: .destructive) {
                                removing = mac
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(mac.name)
                                Text(mac.pairing.host).font(.footnote).foregroundStyle(.secondary)
                                if mac.confirmed == false {
                                    Text("Has not answered yet")
                                        .font(.footnote).foregroundStyle(.orange)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                Button("Add a Mac", systemImage: "plus") { adding = true }
                Link("Privacy policy", destination: Links.privacy)
                if macs.contains(where: { $0.confirmed == false }) {
                    Text(
                        "A new Mac counts once it answers, at its first request or “openvault phone push”. If Terminal said “not paired”, remove it here and pair again."
                    )
                    .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Macs")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
            .alert("Name of this Mac", isPresented: present($renaming), presenting: renaming) { mac in
                TextField("Name", text: $name)
                Button("Save") {
                    // Empty: back to the name the Mac reports.
                    rename(mac.id, Pairing.label(name))
                }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog(
                "Remove \(removing?.name ?? String(localized: "this Mac"))?", isPresented: present($removing),
                titleVisibility: .visible, presenting: removing
            ) { mac in
                Button("Remove", role: .destructive) { remove(mac) }
            } message: { _ in
                Text("Also run “openvault phone remove” on that Mac.")
            }
        }
        .tint(.primary)
        .sheet(isPresented: $adding) {
            NavigationStack {
                PairView(paired: macs) {
                    add($0)
                    adding = false
                } cancel: {
                    adding = false
                }
            }
            .tint(.primary)
        }
    }

    private func present(_ item: Binding<Enrollment?>) -> Binding<Bool> {
        Binding(get: { item.wrappedValue != nil }, set: { if !$0 { item.wrappedValue = nil } })
    }
}
