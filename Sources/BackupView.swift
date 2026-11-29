import SwiftUI
import UniformTypeIdentifiers

/// Backup and restore on the main screen (patch 0021), see `SetupBackup`. For a reinstall that
/// loses the Keychain, a new signing team say: restoring keeps the server key, so every device and
/// router keeps working without being set up again.
///
/// The section only sets `panel` and `picking`: the sheet and the file picker hang off the whole list
/// (`backupPresenters`), because a List builds its rows lazily, and a sheet attached to a row closes
/// when the row is rebuilt or scrolled away, as the keyboard coming up does.
struct BackupSection: View {
    @ObservedObject var model: Model
    @Binding var picking: Bool
    @Binding var panel: Panel?

    struct PickedFile {
        let name: String
        /// Nil when it couldn't be read.
        let data: Data?
    }

    enum Panel: Identifiable {
        case backup
        case restore(PickedFile)
        var id: String {
            switch self {
            case .backup: "backup"
            case let .restore(file): "restore.\(file.name)"
            }
        }
    }

    var body: some View {
        Section {
            Button("Back Up Setup…") { panel = .backup }
                .disabled(!model.wireGuardLoaded)
                .accessibilityIdentifier("backup.make")
            Button("Restore from Backup…") { picking = true }
                .accessibilityIdentifier("backup.restore")
        } header: {
            Text("Backup")
        } footer: {
            Text("A file with the WireGuard keys, every device and the settings, encrypted with a passphrase you choose. Restoring it after a reinstall brings them back, so no device needs adding again.")
        }
    }

    /// A backup is a few KB: anything over 5 MB isn't one. The limit holds during the read itself,
    /// not by the file's size metadata, which can be missing or stale: at most one byte past it is read.
    static func read(_ url: URL) -> PickedFile {
        let limit = 5_000_000
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let handle = try? FileHandle(forReadingFrom: url)
        defer { try? handle?.close() }
        let data = (try? handle?.read(upToCount: limit + 1)) ?? nil
        return PickedFile(name: url.lastPathComponent, data: (data?.count ?? 0) > limit ? nil : data)
    }
}

extension View {
    /// The backup sheet and file picker, on a view that stays put while they're up (see `BackupSection`).
    func backupPresenters(model: Model, picking: Binding<Bool>, panel: Binding<BackupSection.Panel?>) -> some View {
        fileImporter(isPresented: picking, allowedContentTypes: [.item]) { result in
            guard case let .success(url) = result else { return }
            panel.wrappedValue = .restore(BackupSection.read(url))
        }
        .sheet(item: panel) { which in
            switch which {
            case .backup: BackupSheet(model: model)
            case let .restore(file): RestoreSheet(model: model, file: file)
            }
        }
    }
}

/// Passphrase twice, then the encrypted file to save with the share sheet.
struct BackupSheet: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var again = ""
    @State private var working = false
    @State private var file: URL?
    @State private var devices = 0
    @State private var problem: String?

    private var weakness: String? { SetupBackup.passphraseProblem(passphrase) }
    private var ready: Bool { weakness == nil && passphrase == again }

    var body: some View {
        NavigationStack {
            Form {
                if let file {
                    Section {
                        Label("Backup made: \(devices == 1 ? "1 device" : "\(devices) devices"), checked to open with your passphrase", systemImage: "checkmark.seal.fill")
                        ShareLink(item: file) {
                            Label("Save the Backup File…", systemImage: "square.and.arrow.up")
                        }
                        .accessibilityIdentifier("backup.share")
                    } footer: {
                        Text("Choose Save to Files, iCloud Drive for example. Keep the passphrase safe too: without it the file can't be opened, and Tether can't recover it.")
                    }
                } else {
                    Section {
                        SecureField("Passphrase", text: $passphrase)
                            .accessibilityIdentifier("backup.passphrase")
                        SecureField("Passphrase again", text: $again)
                            .accessibilityIdentifier("backup.passphraseAgain")
                    } footer: {
                        if passphrase.isEmpty {
                            Text("It encrypts the file, which holds the private keys, and anyone with the file can try guesses offline. Use at least \(SetupBackup.minimumPassphrase) characters: a few unrelated words is easy to remember and hard to guess.")
                        } else if let weakness {
                            Text(weakness)
                        } else {
                            Text(again.isEmpty || again == passphrase ? "It encrypts the file, which holds the private keys." : "The two don't match.")
                        }
                    }
                    if let problem {
                        Section { Text(problem).foregroundStyle(.red) }
                    }
                    Section {
                        Button(action: make) {
                            HStack {
                                Text("Make Backup")
                                if working { Spacer(); ProgressView() }
                            }
                        }
                        .disabled(working || !ready)
                        .accessibilityIdentifier("backup.go")
                    }
                }
            }
            .navigationTitle("Back Up Setup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(file == nil ? "Cancel" : "Done") { dismiss() }
                }
            }
        }
        .interactiveDismissDisabled(working)
        // The share sheet has made its copy by now. The file is encrypted, but there's no need to keep it.
        .onDisappear { if let file { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) } }
    }

    private func make() {
        guard let backup = model.backup() else {
            problem = "The saved setup isn't loaded right now, so there's nothing safe to back up."
            return
        }
        working = true
        problem = nil
        let secret = passphrase
        Task {
            do {
                let data = try await Task.detached(priority: .userInitiated) { try backup.sealed(passphrase: secret) }.value
                let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let url = dir.appendingPathComponent(SetupBackup.fileName())
                try data.write(to: url, options: [.atomic, .completeFileProtection])
                devices = backup.setup.peers.count
                passphrase = ""
                again = ""
                file = url
            } catch {
                problem = "The backup couldn't be made: \(error)"
            }
            working = false
        }
    }
}

/// Passphrase, then what the file holds, then a confirmed restore. Nothing changes until that's saved.
struct RestoreSheet: View {
    @ObservedObject var model: Model
    let file: BackupSection.PickedFile
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var working = false
    @State private var opened: SetupBackup?
    @State private var problem: String?
    @State private var confirming = false
    @State private var restored = false

    var body: some View {
        NavigationStack {
            Form {
                if restored, let opened {
                    Section {
                        Label("Restored \(count(opened.setup.peers.count)). Tether is using the backup's keys now.", systemImage: "checkmark.circle.fill")
                            .accessibilityIdentifier("restore.done")
                    }
                } else if let opened {
                    contents(opened)
                } else if file.data == nil {
                    Section {
                        Text("\(file.name) can't be read, or is too big to be a Tether backup. Nothing was restored.")
                            .foregroundStyle(.red)
                    }
                } else {
                    Section {
                        LabeledContent("File", value: file.name)
                        SecureField("Passphrase", text: $passphrase)
                            .accessibilityIdentifier("restore.passphrase")
                    } footer: {
                        Text("The one chosen when the backup was made.")
                    }
                    Section {
                        Button(action: open) {
                            HStack {
                                Text("Open Backup")
                                if working { Spacer(); ProgressView() }
                            }
                        }
                        .disabled(working || passphrase.isEmpty)
                        .accessibilityIdentifier("restore.open")
                    }
                }
                if let problem {
                    Section { Text(problem).foregroundStyle(.red).accessibilityIdentifier("restore.problem") }
                }
            }
            .navigationTitle("Restore")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(restored ? "Done" : "Cancel") { dismiss() }
                }
            }
        }
        .interactiveDismissDisabled(working)
    }

    private func count(_ n: Int) -> String { n == 1 ? "1 device" : "\(n) devices" }

    @ViewBuilder
    private func contents(_ backup: SetupBackup) -> some View {
        let fingerprint = SetupBackup.fingerprint(backup.setup)
        let same = model.wireGuardLoaded && SetupBackup.fingerprint(model.backup()?.setup ?? backup.setup) == fingerprint
        Section {
            LabeledContent("Made", value: backup.created.formatted(date: .abbreviated, time: .shortened))
            LabeledContent("By", value: backup.madeBy)
            LabeledContent("Server key", value: same ? "\(fingerprint)…, the one in use now" : "\(fingerprint)…, not the one in use now")
            LabeledContent("Next device's code", value: backup.setup.ready == nil ? "a new one" : "kept")
        } header: {
            Text("This backup")
        }
        Section {
            if backup.setup.peers.isEmpty {
                Text("No devices")
            }
            ForEach(backup.setup.peers) { peer in
                LabeledContent(peer.name, value: peer.address)
            }
        } header: {
            Text("Devices: \(backup.setup.peers.count)")
        }
        Section {
            if let on = backup.vpnMode { LabeledContent("Keep running with a VPN", value: on ? "on" : "off") }
            if let on = backup.wifiMode { LabeledContent("Share over home Wi-Fi", value: on ? "on" : "off") }
            if let g = backup.batteryGuard { LabeledContent("Stop on low battery", value: g.enabled ? "under \(g.threshold)%" : "off") }
            if let m = backup.meter {
                LabeledContent("Data allotment", value: "\(m.allotment / 1_000_000_000) GB, resets on day \(m.resetDay)")
            }
        } header: {
            Text("Settings")
        }
        Section {
            Button("Restore \(count(backup.setup.peers.count))…", role: .destructive) { confirming = true }
                .disabled(working)
                .accessibilityIdentifier("restore.go")
                .confirmationDialog("Replace the setup on this iPhone?", isPresented: $confirming, titleVisibility: .visible) {
                    Button("Restore", role: .destructive, action: apply)
                } message: {
                    Text("Tether has \(count(model.wireGuardPeers.count)) now. After the restore it has the backup's \(count(backup.setup.peers.count)) and server key; a device that isn't in the backup stops connecting.")
                }
        } footer: {
            Text("Replaces the keys and devices here, and the settings above. Devices in the backup connect again as they were.")
        }
    }

    private func open() {
        guard let data = file.data else { return }
        working = true
        problem = nil
        let secret = passphrase
        Task {
            do {
                opened = try await Task.detached(priority: .userInitiated) { try SetupBackup.open(data, passphrase: secret) }.value
                passphrase = ""
            } catch {
                problem = "\(error)"
            }
            working = false
        }
    }

    private func apply() {
        guard let opened else { return }
        do {
            try model.restore(opened)
            restored = true
            problem = nil
        } catch {
            problem = "Nothing was restored: the setup couldn't be saved (\(error))."
        }
    }
}
