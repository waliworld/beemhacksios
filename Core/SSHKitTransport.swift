import Foundation
import SSHKit

// The real SSHTransport (Ssh.swift), backed by SSHKit (https://github.com/Lakr233/SSHKit),
// which wraps libssh from source — no prebuilt binary, so it links for every Apple
// architecture the same way the rest of the app does.
//
// The head unit's sshd forces HostKeyAlgorithms=+ssh-rsa / PubkeyAcceptedAlgorithms=+ssh-rsa
// (Ssh.swift's own comment); SSHKit's `.legacyRSA` algorithm profile asks for exactly that,
// which is the whole reason this library was chosen over Apple's own swift-nio-ssh (which
// cannot do legacy ssh-rsa at all). Per the SSHTransport contract, the host key is never
// checked or stored (every car's hotspot shares one address and a unit's key can change).
//
// SSHTransport's three methods are synchronous (Core/Store.swift already calls them that
// way, with its own fake transport in tests), but SSHKit's API is async/await throughout.
// `sync(_:)` bridges the two with a semaphore; callers must already be off the main thread,
// exactly like EnetClient.request already requires (Enet.swift's own comment says so).
//
// NOT YET BENCH-TESTED against a real head unit. Wire it in, then prove it on the car before
// trusting it for anything beyond a read-only `checkCoding` probe.

final class SSHKitTransport: SSHTransport {
    private let host: String
    private let port: UInt16
    private let user: String
    private let privateKeyPath: String
    private var connection: SSHConnection?

    /// `privateKeyPath` is a path already on disk (PocketCredentialStore.url(for: .sshRootKey)),
    /// never an in-memory PEM string — SSHKit's key auth takes a file path.
    init(host: String, port: UInt16 = 22, user: String = "root", privateKeyPath: String) {
        self.host = host; self.port = port; self.user = user; self.privateKeyPath = privateKeyPath
    }

    private var configuration: SSHClientConfiguration {
        SSHClientConfiguration(
            host: host, port: port, username: user,
            authentication: .privateKeyFile(path: privateKeyPath),
            hostKeyPolicy: .insecureAcceptAnyHostKey,
            timeout: 20,
            algorithmProfile: .legacyRSA
        )
    }

    /// Blocks the calling thread until `body` finishes. Must not be called on the main thread.
    /// `Box` (not a plain captured `var`) holds the result so this compiles cleanly under
    /// strict concurrency checking: the semaphore, not the compiler, proves there is no race,
    /// since `signal()` happens only after the write and `wait()` only returns after `signal()`.
    private final class Box<T>: @unchecked Sendable { var outcome: Result<T, Error>? }

    private func sync<T>(_ body: @escaping () async throws -> T) throws -> T {
        precondition(!Thread.isMainThread, "SSHKitTransport must not be driven from the main thread.")
        let semaphore = DispatchSemaphore(value: 0)
        let box = Box<T>()
        Task {
            do { box.outcome = .success(try await body()) }
            catch { box.outcome = .failure(error) }
            semaphore.signal()
        }
        semaphore.wait()
        switch box.outcome! {
        case .success(let value): return value
        case .failure(let error): throw SSHError(describeSSHFailure(error))
        }
    }

    func connect() throws {
        connection = try sync { try await SSHClient.connect(configuration: self.configuration) }
    }

    func exec(_ command: String, input: [UInt8], capture: Bool) throws -> SSHExecResult {
        guard let connection else { throw SSHError("SSH is not connected.") }
        return try sync {
            let handle = try await connection.openCommand(command)
            if !input.isEmpty { try await handle.write(Data(input)) }
            try await handle.sendEOF()
            var stdout = Data(); var status: Int32 = -1
            for await event in handle.events {
                switch event {
                case .standardOutput(let chunk): if capture { stdout.append(chunk) }
                case .standardError: break
                case .closed(let exitStatus, _): status = exitStatus
                }
            }
            return SSHExecResult(status: status, stdout: [UInt8](stdout))
        }
    }

    func close() {
        guard let connection else { return }
        self.connection = nil
        _ = try? sync { try await connection.close() }
    }
}

private func describeSSHFailure(_ error: Error) -> String {
    if let e = error as? SSHKitError { return e.localizedDescription }
    return (error as NSError).localizedDescription
}
