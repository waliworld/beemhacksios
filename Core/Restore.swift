import Foundation

// Coding RESTORE orchestration, ported from installer/coding_backup.py restore().
// Gated by a CAFD match + explicit confirmation, delegates SecurityAccess to the
// on-device signer (nil on a client build -> refuses safely), writes via the verified
// apply sequence, then re-reads the SVK to report whether the CAFD was re-established.
//
// Risk: this WRITES to the car. It is gated, confirmation-required, and a no-op without
// a signer. It must be bench-proven on the maintainer's own car before customer use.

struct RestoreReport {
    var written: [UInt16]
    var failed: [(did: UInt16, why: String)]
    var cafdAfter: [String]
    var cafdVersionsAfter: [String]?        // nil = the SVK could not be re-read
    var cafdRestored: Bool? = nil           // nil = could not confirm (SVK unreadable)
    var cafdMissing: [String]? = nil
    var dryRun: Bool = false

    var isComplete: Bool { failed.isEmpty }
    /// True only when every block wrote AND the expected CAFD is back — the gate the
    /// one-click flow uses before letting the Store run.
    var safeForStore: Bool { isComplete && cafdRestored == true }
}

/// The CAFD label format shared by the backup and the live read-back
/// (e.g. "CAFD_00000011_003_019_005"), matching installer/srec.py + coding_backup.py.
func cafdLabel(_ versionHex: String, _ trip: String) -> String {
    String(SRecord.ncdFilename(versionHex, trip).dropLast(4))   // strip ".ncd"
}

enum CodingRestore {
    /// Non-wiped CAFD labels the backup expects the car to hold.
    static func expectedCafds(_ snap: CodingSnapshot) -> Set<String> {
        Set(snap.cafdRecords
            .filter { !CodingBackup.isWipedCafd($0.versionHex) }
            .map { cafdLabel($0.versionHex, $0.tripText) })
    }

    /// Write the backup's coding back to the car. `signer` nil => refuse (no credential
    /// in this build). `dryRun` validates the gate and writes nothing.
    static func restore(_ client: EnetClient, backup snap: CodingSnapshot, signer: SecurityAccessSigner?, confirm: Bool, dryRun: Bool = false, log: @escaping (String) -> Void = { _ in }) throws -> RestoreReport {
        guard let coding = snap.coding, !coding.dids.isEmpty else {
            throw CodingError("This backup has no coding data to restore. Code HU_MGU by FA in E-Sys / BimmerCode, or restore the .ncd with Autel.")
        }
        if !dryRun && !confirm {
            throw CodingError("Refusing to write coding without confirmation. A wrong coding write can leave the HMI partly-coded.")
        }
        let expected = expectedCafds(snap)
        if expected.isEmpty { throw CodingError("The backup has no valid CAFD identifier and version to verify.") }

        // Match gate: the car must already hold the backup's CAFD versions (or report a
        // wiped CAFD, which the NCD alone cannot restore).
        let live = try Diag.readSvk(client)
        let installed = Set(live.allNamed("CAFD")
            .filter { !CodingBackup.isWipedCafd($0.versionHex) }
            .map { cafdLabel($0.versionHex, $0.tripText) })
        let matched: Bool
        if installed.isEmpty {
            log("The head unit reports a wiped or missing CAFD. The NCD alone cannot confirm CAFD recovery; FA-code the unit (E-Sys / BimmerCode) if restore does not re-establish it.")
            matched = false
        } else if !expected.isSubset(of: installed) {
            throw CodingError("The installed CAFD versions do not match the backup. The head unit reports \(installed.sorted().joined(separator: ", ")); the backup requires \(expected.sorted().joined(separator: ", ")).")
        } else {
            log("All expected CAFD versions match the backup.")
            matched = true
        }

        if dryRun {
            log(matched ? "Dry run only — nothing was written to the car."
                        : "Dry run incomplete — confirm the original CAFD assignment before relying on this backup. Nothing was written.")
            return RestoreReport(written: coding.dids.map { $0.0 }, failed: [], cafdAfter: [],
                                 cafdVersionsAfter: nil, cafdRestored: nil,
                                 cafdMissing: matched ? nil : expected.sorted(), dryRun: true)
        }

        guard let signer else {
            throw CodingError("Coding restore needs SecurityAccess (27 02), and this build has no signing credential. Restore the saved .ncd with Autel / E-Sys / BimmerCode, or use a maintainer build that holds the credential. (Backing up coding needs no signer.)")
        }

        let shortVin = snap.vin.flatMap { $0.count >= 7 ? String($0.suffix(7)) : nil }
        let proto = CodingProtocol(client: client, log: log)
        var report = try proto.writeCoding(coding.dids, shortVin: shortVin, signer: signer)

        if let after = report.cafdVersionsAfter {
            let afterSet = Set(after)
            report.cafdRestored = expected.isSubset(of: afterSet)
            report.cafdMissing = expected.subtracting(afterSet).sorted()
        } else {
            report.cafdRestored = nil
        }

        if !report.failed.isEmpty {
            log("RESTORE INCOMPLETE: \(report.failed.count) coding block(s) failed to write or verify.")
        } else if report.cafdRestored == false {
            log("Coding values matched on read-back, but the expected CAFD is missing or at a different version (\((report.cafdMissing ?? []).joined(separator: ", "))). Hold the Store until the CAFD is re-established.")
        } else if report.cafdRestored == nil {
            log("Coding values matched on read-back. CAFD recovery could not be confirmed (SVK unreadable). Verify before installing the Store.")
        } else {
            log("Every coding block and expected CAFD version matched before reset. Verify again after the head unit restarts.")
        }
        return report
    }
}
