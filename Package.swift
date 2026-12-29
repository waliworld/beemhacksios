// swift-tools-version: 5.9
import PackageDescription

// The parser and report model also run without an iPhone, adapter or network.
//
// SSHKit (https://github.com/Lakr233/SSHKit) backs the real SSHTransport in
// Core/SSHKitTransport.swift. It wraps libssh from source (no prebuilt binary, so it links
// for every Apple architecture like the rest of this package) and offers a `.legacyRSA`
// algorithm profile for the head unit's forced ssh-rsa, which Apple's own swift-nio-ssh
// cannot do at all (see Core/Ssh.swift's own comment on why). Declaring its own tools-version
// 6.0 does not force this package to 6.0 — SwiftPM builds each dependency per its own manifest.
let package = Package(
    name: "PocketCore",
    platforms: [.macOS(.v12), .iOS(.v16)],
    dependencies: [
        .package(url: "https://github.com/Lakr233/SSHKit.git", from: "0.1.6")
    ],
    targets: [
        .target(name: "PocketCore", dependencies: [.product(name: "SSHKit", package: "SSHKit")], path: "Core"),
        .testTarget(name: "PocketCoreTests", dependencies: ["PocketCore"], path: "Tests")
    ]
)
