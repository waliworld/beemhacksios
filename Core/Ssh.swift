import Foundation

// SSH transport for the rooted head unit, used by the Store installer (Core/Store.swift).
//
// The box/desktop shell out to the OpenSSH client; mgu-install.js pushes files by piping a
// tar archive into `ssh ... 'tar -xf -'` and runs the on-car deploy tool over the same exec
// channel, so the only primitive needed is "run a remote command with optional stdin and
// captured stdout". That is the SSHTransport protocol here.
//
// The head unit authenticates with a legacy RSA key over ssh-rsa (its sshd forces
// HostKeyAlgorithms=+ssh-rsa / PubkeyAcceptedAlgorithms=+ssh-rsa), which apple/swift-nio-ssh
// cannot do. The concrete transport is therefore libssh2-backed and wired into the app at
// M7 (bench-validated like the flash executor); all the Store orchestration in Core is
// written against this protocol and exercised in CI with a fake transport.

struct SSHError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }

struct SSHCredentials {
    let host: String
    let port: Int
    let user: String
    let privateKeyPEM: String

    init(host: String, port: Int = 22, user: String = "root", privateKeyPEM: String) {
        self.host = host; self.port = port; self.user = user; self.privateKeyPEM = privateKeyPEM
    }
}

struct SSHExecResult {
    let status: Int32
    let stdout: [UInt8]
    var stdoutText: String { String(decoding: stdout, as: UTF8.self) }
    var ok: Bool { status == 0 }
}

/// Run remote commands on the head unit over SSH. `input` is written to the command's stdin
/// (empty for none); `capture` requests its stdout. Implementations must not verify or store
/// the host key (every car's hotspot shares one address and a unit's key can change).
protocol SSHTransport: AnyObject {
    func connect() throws
    func exec(_ command: String, input: [UInt8], capture: Bool) throws -> SSHExecResult
    func close()
}

extension SSHTransport {
    /// Run a command with no stdin and captured stdout.
    @discardableResult
    func run(_ command: String) throws -> SSHExecResult { try exec(command, input: [], capture: true) }
}

/// Single-quote a value for a POSIX shell (mgu-install.js shQuote).
func shQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
