import Foundation
import Crypto
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Security)
import Security
#endif

// MARK: - OAuth Configuration

public enum ClaudeOAuthConfig {
    public static let authorizationURL = "https://claude.ai/oauth/authorize"
    public static let tokenURL = "https://console.anthropic.com/v1/oauth/token"
    public static let clientID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
    public static let redirectURI = "https://console.anthropic.com/oauth/code/callback"
    public static let scopes = "org:create_api_key user:profile user:inference"
}

// MARK: - Token Response

public struct ClaudeTokenResponse: Codable, Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let tokenType: String
    public let expiresIn: Int
    public let expiresAt: Date

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case refreshToken = "refresh_token"
        case tokenType = "token_type"
        case expiresIn = "expires_in"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        accessToken = try container.decode(String.self, forKey: .accessToken)
        refreshToken = try container.decodeIfPresent(String.self, forKey: .refreshToken)
        tokenType = try container.decode(String.self, forKey: .tokenType)
        expiresIn = try container.decode(Int.self, forKey: .expiresIn)
        expiresAt = Date().addingTimeInterval(TimeInterval(expiresIn))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(accessToken, forKey: .accessToken)
        try container.encodeIfPresent(refreshToken, forKey: .refreshToken)
        try container.encode(tokenType, forKey: .tokenType)
        try container.encode(expiresIn, forKey: .expiresIn)
    }
}

// MARK: - PKCE Helper

public struct PKCEParameters: Sendable {
    public let codeVerifier: String
    public let codeChallenge: String
    public let state: String

    public init() {
        self.state = Self.generateState()
        self.codeVerifier = Self.generateCodeVerifier()
        self.codeChallenge = Self.generateCodeChallenge(from: codeVerifier)
    }

    private static func generateState() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        fillRandomBytes(&bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func generateCodeVerifier() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        fillRandomBytes(&bytes)
        return Data(bytes).base64URLEncodedString()
    }

    private static func fillRandomBytes(_ bytes: inout [UInt8]) {
        #if canImport(Security)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        #else
        for i in bytes.indices {
            bytes[i] = UInt8.random(in: 0...255)
        }
        #endif
    }

    private static func generateCodeChallenge(from verifier: String) -> String {
        let data = Data(verifier.utf8)
        let hash = SHA256.hash(data: data)
        return Data(hash).base64URLEncodedString()
    }
}

// MARK: - OAuth Error

public enum ClaudeOAuthError: Error, LocalizedError {
    case invalidURL
    case networkError(Error)
    case invalidResponse
    case tokenExchangeFailed(String)
    case missingCodeVerifier

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Invalid OAuth URL"
        case .networkError(let error):
            return "Network error: \(error.localizedDescription)"
        case .invalidResponse:
            return "Invalid response from server"
        case .tokenExchangeFailed(let message):
            return "Token exchange failed: \(message)"
        case .missingCodeVerifier:
            return "Missing code verifier for token exchange"
        }
    }
}

// MARK: - OAuth Client

public actor ClaudeOAuthClient {
    private var currentPKCE: PKCEParameters?
    private let urlSession: URLSession

    public init(urlSession: URLSession = .shared) {
        self.urlSession = urlSession
    }

    /// Generate the authorization URL for OAuth login
    /// - Returns: Tuple containing the authorization URL and PKCE parameters
    public func generateAuthorizationURL() -> (url: URL, pkce: PKCEParameters)? {
        let pkce = PKCEParameters()
        currentPKCE = pkce

        var components = URLComponents(string: ClaudeOAuthConfig.authorizationURL)
        components?.queryItems = [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: ClaudeOAuthConfig.clientID),
            URLQueryItem(name: "redirect_uri", value: ClaudeOAuthConfig.redirectURI),
            URLQueryItem(name: "scope", value: ClaudeOAuthConfig.scopes),
            URLQueryItem(name: "state", value: pkce.state),
            URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
            URLQueryItem(name: "code_challenge_method", value: "S256")
        ]

        guard let url = components?.url else {
            return nil
        }

        return (url, pkce)
    }

    /// Exchange authorization code for tokens
    /// - Parameters:
    ///   - code: The authorization code received from the callback
    ///   - codeVerifier: The PKCE code verifier (optional if using stored PKCE)
    /// - Returns: Token response containing access and refresh tokens
    public func exchangeCodeForTokens(
        code: String,
        codeVerifier: String? = nil
    ) async throws -> ClaudeTokenResponse {
        let verifier: String
        if let codeVerifier = codeVerifier {
            verifier = codeVerifier
        } else if let storedPKCE = currentPKCE {
            verifier = storedPKCE.codeVerifier
        } else {
            throw ClaudeOAuthError.missingCodeVerifier
        }

        guard let url = URL(string: ClaudeOAuthConfig.tokenURL) else {
            throw ClaudeOAuthError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        let bodyParams = [
            "grant_type": "authorization_code",
            "client_id": ClaudeOAuthConfig.clientID,
            "code": code,
            "redirect_uri": ClaudeOAuthConfig.redirectURI,
            "code_verifier": verifier
        ]

        request.httpBody = bodyParams
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0.value)" }
            .joined(separator: "&")
            .data(using: .utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw ClaudeOAuthError.networkError(error)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw ClaudeOAuthError.invalidResponse
        }

        if httpResponse.statusCode != 200 {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw ClaudeOAuthError.tokenExchangeFailed(errorMessage)
        }

        do {
            let tokenResponse = try JSONDecoder().decode(ClaudeTokenResponse.self, from: data)
            currentPKCE = nil
            return tokenResponse
        } catch {
            throw ClaudeOAuthError.invalidResponse
        }
    }

    /// Refresh access token using refresh token
    /// - Parameter refreshToken: The refresh token
    /// - Returns: New token response
    public func refreshAccessToken(refreshToken: String) async throws -> ClaudeTokenResponse {
        guard let url = URL(string: ClaudeOAuthConfig.tokenURL) else {
            throw ClaudeOAuthError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        let bodyParams = [
            "grant_type": "refresh_token",
            "client_id": ClaudeOAuthConfig.clientID,
            "refresh_token": refreshToken
        ]

        request.httpBody = bodyParams
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? $0.value)" }
            .joined(separator: "&")
            .data(using: .utf8)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await urlSession.data(for: request)
        } catch {
            throw ClaudeOAuthError.networkError(error)
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw ClaudeOAuthError.invalidResponse
        }

        if httpResponse.statusCode != 200 {
            let errorMessage = String(data: data, encoding: .utf8) ?? "Unknown error"
            throw ClaudeOAuthError.tokenExchangeFailed(errorMessage)
        }

        do {
            return try JSONDecoder().decode(ClaudeTokenResponse.self, from: data)
        } catch {
            throw ClaudeOAuthError.invalidResponse
        }
    }

    /// Clear stored PKCE parameters
    public func clearPKCE() {
        currentPKCE = nil
    }
}

// MARK: - Data Extension

extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
