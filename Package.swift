// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "SwiftCCOAuth",
    platforms: [
        .iOS(.v15),
        .macOS(.v12),
        .tvOS(.v15),
        .watchOS(.v8)
    ],
    products: [
        .library(
            name: "SwiftCCOAuth",
            targets: ["SwiftCCOAuth"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        .target(
            name: "SwiftCCOAuth",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
            ]),
        .testTarget(
            name: "SwiftCCOAuthTests",
            dependencies: ["SwiftCCOAuth"]
        ),
    ]
)
