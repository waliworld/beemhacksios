import SwiftUI

// Root enrollment, Store install, coding backup/restore and flash — the desktop One-Click
// steps (installer/bimmhacks_installer.py ONE_CLICK_STEPS: backup -> flash -> restore ->
// store), brought to the phone in the same order and behind the same gates:
//
//   * every write needs its credential imported first (PocketCredentialStore) — none of
//     them are ever bundled, so a build straight off the Store does nothing privileged;
//   * every write needs an explicit confirmation tap, and flash needs a typed confirmation;
//   * SSH is the one piece not yet bench-tested against a real head unit (SSHKitTransport.swift).
//
// This never touches PocketModel's existing read-only flow; it is a separate object so the
// proven 0.2.1 behavior (Vehicle/Reports/Backups) cannot regress from this work.

@MainActor
final class RootStoreModel: ObservableObject {
    @Published var credentials: Set<PocketCredential> = []
    @Published private(set) var log: [String] = []
    @Published private(set) var busy = false
    @Published private(set) var lastError: String?
    @Published private(set) var enrollStatus: String?
    @Published private(set) var liveSnapshot: CodingSnapshot?
    @Published private(set) var restoreReport: RestoreReport?
    @Published var forceCoding = false

    init() { refreshCredentials() }

    private static func loadPresence() -> Set<PocketCredential> {
        Set(PocketCredential.allCases.filter { PocketCredentialStore.isPresent($0) })
    }

    func refreshCredentials() { credentials = Self.loadPresence() }

    func has(_ credential: PocketCredential) -> Bool { credentials.contains(credential) }

    func importCredential(_ credential: PocketCredential, from url: URL) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        do {
            try PocketCredentialStore.importFile(from: url, as: credential)
            refreshCredentials()
            append("Imported \(credential.title).")
        } catch {
            lastError = error.localizedDescription
        }
    }

    func removeCredential(_ credential: PocketCredential) {
        PocketCredentialStore.remove(credential)
        refreshCredentials()
        append("Removed \(credential.title).")
    }

    private func append(_ line: String) { log.append(line) }

    private func run(_ label: String, _ body: @escaping () throws -> Void) {
        guard !busy else { return }
        busy = true; lastError = nil
        append("— \(label) —")
        Task.detached(priority: .userInitiated) { [weak self] in
            do { try body() }
            catch { await MainActor.run { self?.lastError = error.localizedDescription } }
            await MainActor.run { self?.busy = false }
        }
    }

    // MARK: - Root

    /// Read-only: the enrollment challenge over ENET, with no write to the car.
    func checkEnrollment(host: String) {
        run("Checking SSH enrollment") { [weak self] in
            let client = EnetClient(host: host)
            try client.connect()
            defer { client.close() }
            let challenge = try Enroll.readChallenge(client)
            Task { @MainActor in self?.enrollStatus = "The head unit returned a challenge (\(challenge.prefix(8))…). Not yet enrolled, or re-enrolling." }
        }
    }

    /// Writes the enrollment certificate, activating debug SSH (root, port 22) on the car.
    /// Needs the enrollment key and both PMO credentials imported first.
    func enrollSSH(host: String) {
        guard has(.enrollmentKey), has(.pmoCertificate), has(.pmoKey) else {
            lastError = "Import the enrollment key and both PMO credentials first."
            return
        }
        run("Enrolling SSH root access") { [weak self] in
            guard let ek = PocketCredentialStore.text(.enrollmentKey),
                  let pmoCert = PocketCredentialStore.text(.pmoCertificate),
                  let pmoKey = PocketCredentialStore.text(.pmoKey) else {
                throw StoreError("A credential file could not be read.")
            }
            let client = EnetClient(host: host)
            try client.connect()
            defer { client.close() }
            let challenge = try Enroll.readChallenge(client)
            let cert = try Enroll.build(challenge: challenge, enrollmentKeyPem: ek, pmoCertPem: pmoCert, pmoKeyPem: pmoKey)
            let status = try Enroll.installCertificate(client, cert: cert, pmoCertPem: pmoCert)
            let confirmed = Enroll.readbackCertificateAddress(client)
            Task { @MainActor in
                self?.enrollStatus = status == 0
                    ? "SSH root access is active (status 0x00\(confirmed ? ", confirmed" : "")). Import the SSH root key next."
                    : "The head unit rejected enrollment (status 0x\(String(format: "%02X", status)))."
            }
        }
    }

    // MARK: - Store install

    /// Fetches the catalog and installs it over SSH — the on-car half of the Store step.
    /// Needs the SSH root key imported, and the unit already enrolled (above).
    func installStore(host: String, owner: String = "robertnisipeanu", repo: String = "mgu-store") {
        guard !busy else { return }
        guard has(.sshRootKey) else { lastError = "Import the SSH root key first."; return }
        guard let keyPath = PocketCredentialStore.url(for: .sshRootKey)?.path else { return }
        busy = true; lastError = nil
        append("— Installing from the MGU Store —")
        let options = InstallOptions(forceCoding: forceCoding)
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let (_, entries) = try await CatalogFetch.fetchCatalog(owner: owner, repo: repo)
                let components = try await CatalogFetch.fetchComponents(owner: owner, repo: repo, entries: entries)
                let ssh = SSHKitTransport(host: host, privateKeyPath: keyPath)
                // SSHKitTransport's own methods block their calling thread; run them off the
                // Task's cooperative thread with a dedicated Thread so they cannot starve it.
                let outcome: Result<Store.InstallOutcome, Error> = await self?.onDedicatedThread {
                    try ssh.connect()
                    defer { ssh.close() }
                    return try Store.install(ssh, components: components, options: options,
                                             mtime: Int(Date().timeIntervalSince1970)) { line in
                        Task { @MainActor in self?.append(line) }
                    }
                } ?? .failure(StoreError("Pocket closed before the install finished."))
                await MainActor.run {
                    switch outcome {
                    case .success(.installed): self?.append("Store install finished.")
                    case .success(.codingBlocked(let why)): self?.lastError = "Not installed: \(why)."
                    case .success(.failed(let status)): self?.lastError = "The install on the unit ended with status \(status)."
                    case .failure(let error): self?.lastError = error.localizedDescription
                    }
                    self?.busy = false
                }
            } catch {
                await MainActor.run { self?.lastError = error.localizedDescription; self?.busy = false }
            }
        }
    }

    /// Runs a synchronous, possibly-blocking `body` on its own dedicated thread rather than a
    /// Task's cooperative-pool thread, then resumes with its result or the error it threw.
    private func onDedicatedThread<T>(_ body: @escaping () throws -> T) async -> Result<T, Error> {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                do { continuation.resume(returning: .success(try body())) }
                catch { continuation.resume(returning: .failure(error)) }
            }
        }
    }

    // MARK: - Coding backup + restore (desktop One-Click order: backup -> restore)

    /// A fresh, in-memory backup, read live over ENET. Restore below writes this same
    /// snapshot back — never an old file re-imported from disk.
    func backupCoding(host: String) {
        run("Backing up coding") { [weak self] in
            let client = EnetClient(host: host)
            try client.connect()
            defer { client.close() }
            let snap = try CodingBackup.capture(client) { line in Task { @MainActor in self?.append(line) } }
            Task { @MainActor in
                self?.liveSnapshot = snap
                self?.append(snap.coding != nil ? "Backup captured, with coding." : "Backup captured (no coding read back).")
            }
        }
    }

    /// Writes the backup captured above back onto the SAME car. Refuses without the coding
    /// signer credential (CodingSigner.configured) — a real head unit also rejects a bench key.
    func restoreCoding(host: String, dryRun: Bool) {
        guard let snapshot = liveSnapshot else { lastError = "Back up coding first."; return }
        guard dryRun || has(.codingSigner) else { lastError = "Import the coding signer key first, or use a dry run."; return }
        run(dryRun ? "Checking coding restore (dry run)" : "Restoring coding") { [weak self] in
            let client = EnetClient(host: host)
            try client.connect()
            defer { client.close() }
            let report = try CodingRestore.restore(client, backup: snapshot, signer: CodingSigner.configured(),
                                                   confirm: !dryRun, dryRun: dryRun) { line in
                Task { @MainActor in self?.append(line) }
            }
            Task { @MainActor in self?.restoreReport = report }
        }
    }

    // MARK: - Flash (the highest-risk write — keep this the most gated)

    /// Replays the recorded flash material onto the MGU. Needs the flash security operands
    /// imported. `material` is the imported flash image's bytes; `vin` must match the car.
    func flash(host: String, vin: String, material: [UInt8], contract: String, confirmationText: String) {
        guard confirmationText == "FLASH" else { lastError = "Type FLASH, in capitals, to confirm."; return }
        guard has(.flashOperands) else { lastError = "Import the flash security operands first."; return }
        run("Flashing \(contract)") { [weak self] in
            guard let blob = PocketCredentialStore.bytes(.flashOperands) else { throw StoreError("The flash security operands could not be read.") }
            let operands = try SecurityOperands(blob)
            let data = try FlashData.build(name: contract, vin: vin, material: material)
            let client = EnetClient(host: host)
            try client.connect()
            defer { client.close() }
            let engine = FlashEngine(client: client, operands: operands)
            let result = try engine.run(data) { step, count, percent, _, kind, detail in
                Task { @MainActor in self?.append("\(step)/\(count) (\(percent)%) \(kind): \(detail)") }
            }
            Task { @MainActor in self?.append("Flash finished: \(result)") }
        }
    }
}
