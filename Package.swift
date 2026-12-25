// swift-tools-version:5.9
// The iPhone package, sdk/ios. Xcode looks for this file only at the top of a
// repository, so it is here and not in that folder.
import PackageDescription

let package = Package(
    name: "SiteGoose",
    platforms: [.iOS(.v13)],
    products: [.library(name: "SiteGoose", targets: ["SiteGoose"])],
    targets: [
        .target(name: "SiteGoose", path: "ios/Sources/SiteGoose", resources: [.copy("PrivacyInfo.xcprivacy")]),
        .testTarget(name: "SiteGooseTests", dependencies: ["SiteGoose"], path: "ios/Tests/SiteGooseTests"),
    ]
)
