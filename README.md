# SwiftCCOAuth

A minimal OAuth 2.0 + PKCE authentication library for iOS/macOS apps.

## Features

- OAuth 2.0 with PKCE (Proof Key for Code Exchange) support
- Async/await API
- Thread-safe actor-based design
- Cross-platform support (iOS, macOS, tvOS, watchOS, Linux)

## Requirements

- iOS 15.0+ / macOS 12.0+ / tvOS 15.0+ / watchOS 8.0+
- Swift 5.9+

## Installation

### Swift Package Manager

Add the following to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/kookyleo/swift-cc-oauth.git", from: "0.1.0")
]
```

Or add it through Xcode:
1. File > Add Package Dependencies
2. Enter the repository URL

## Usage

### Generate Authorization URL

```swift
import SwiftCCOAuth

let client = ClaudeOAuthClient()

// Generate authorization URL with PKCE
if let (url, pkce) = await client.generateAuthorizationURL() {
    // Open url in browser/ASWebAuthenticationSession
    // Save pkce.codeVerifier for later use
}
```

### Exchange Code for Tokens

```swift
// After user authorizes, exchange the code for tokens
do {
    let tokens = try await client.exchangeCodeForTokens(code: authorizationCode)
    print("Access Token: \(tokens.accessToken)")
    print("Refresh Token: \(tokens.refreshToken ?? "N/A")")
    print("Expires At: \(tokens.expiresAt)")
} catch {
    print("Error: \(error)")
}
```

### Refresh Access Token

```swift
do {
    let newTokens = try await client.refreshAccessToken(refreshToken: savedRefreshToken)
    // Update stored tokens
} catch {
    print("Error refreshing token: \(error)")
}
```

### iOS/macOS Integration Example

```swift
import AuthenticationServices
import SwiftCCOAuth

class AuthManager: NSObject, ASWebAuthenticationPresentationContextProviding {
    let oauthClient = ClaudeOAuthClient()
    var savedCodeVerifier: String?

    func startLogin() async {
        guard let (url, pkce) = await oauthClient.generateAuthorizationURL() else {
            return
        }

        savedCodeVerifier = pkce.codeVerifier

        let session = ASWebAuthenticationSession(
            url: url,
            callbackURLScheme: "your-app-scheme"
        ) { [weak self] callbackURL, error in
            guard let self = self,
                  let callbackURL = callbackURL,
                  let code = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false)?
                    .queryItems?.first(where: { $0.name == "code" })?.value else {
                return
            }

            Task {
                do {
                    let tokens = try await self.oauthClient.exchangeCodeForTokens(
                        code: code,
                        codeVerifier: self.savedCodeVerifier
                    )
                    // Handle tokens
                } catch {
                    // Handle error
                }
            }
        }

        session.presentationContextProvider = self
        session.start()
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        return ASPresentationAnchor()
    }
}
```

## API Reference

### ClaudeOAuthClient

An actor-based OAuth client for thread-safe token management.

- `generateAuthorizationURL()` - Generate OAuth authorization URL with PKCE
- `exchangeCodeForTokens(code:codeVerifier:)` - Exchange authorization code for tokens
- `refreshAccessToken(refreshToken:)` - Refresh access token
- `clearPKCE()` - Clear stored PKCE parameters

### ClaudeTokenResponse

Token response containing:
- `accessToken` - OAuth access token
- `refreshToken` - OAuth refresh token (optional)
- `tokenType` - Token type (e.g., "Bearer")
- `expiresIn` - Token lifetime in seconds
- `expiresAt` - Token expiration date

### PKCEParameters

PKCE parameters for OAuth flow:
- `codeVerifier` - Random code verifier
- `codeChallenge` - SHA256 hash of code verifier (base64url encoded)
- `state` - Random state for CSRF protection

## License

Apache License 2.0
