import Testing
import Foundation
@testable import SwiftCCOAuth

@Test func testPKCEParametersGeneration() async throws {
    let pkce = PKCEParameters()

    #expect(pkce.state.count == 64)
    #expect(!pkce.codeVerifier.isEmpty)
    #expect(!pkce.codeChallenge.isEmpty)
    #expect(pkce.codeVerifier != pkce.codeChallenge)
}

@Test func testPKCEParametersUniqueness() async throws {
    let pkce1 = PKCEParameters()
    let pkce2 = PKCEParameters()

    #expect(pkce1.state != pkce2.state)
    #expect(pkce1.codeVerifier != pkce2.codeVerifier)
    #expect(pkce1.codeChallenge != pkce2.codeChallenge)
}

@Test func testAuthorizationURLGeneration() async throws {
    let client = ClaudeOAuthClient()
    let result = await client.generateAuthorizationURL()

    #expect(result != nil)

    guard let (url, pkce) = result else {
        return
    }

    let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
    #expect(components != nil)

    let queryItems = components?.queryItems ?? []
    let queryDict = Dictionary(uniqueKeysWithValues: queryItems.compactMap { item -> (String, String)? in
        guard let value = item.value else { return nil }
        return (item.name, value)
    })

    #expect(queryDict["response_type"] == "code")
    #expect(queryDict["client_id"] == ClaudeOAuthConfig.clientID)
    #expect(queryDict["redirect_uri"] == ClaudeOAuthConfig.redirectURI)
    #expect(queryDict["scope"] == ClaudeOAuthConfig.scopes)
    #expect(queryDict["state"] == pkce.state)
    #expect(queryDict["code_challenge"] == pkce.codeChallenge)
    #expect(queryDict["code_challenge_method"] == "S256")
}

@Test func testBase64URLEncoding() async throws {
    let testData = Data([0x00, 0x10, 0x83, 0x10, 0x51, 0x87, 0x20, 0x92, 0x8B])
    let encoded = testData.base64URLEncodedString()

    #expect(!encoded.contains("+"))
    #expect(!encoded.contains("/"))
    #expect(!encoded.contains("="))
}

@Test func testOAuthConfig() async throws {
    #expect(ClaudeOAuthConfig.authorizationURL == "https://claude.ai/oauth/authorize")
    #expect(ClaudeOAuthConfig.tokenURL == "https://console.anthropic.com/v1/oauth/token")
    #expect(ClaudeOAuthConfig.clientID == "9d1c250a-e61b-44d9-88ed-5944d1962f5e")
    #expect(ClaudeOAuthConfig.redirectURI == "https://console.anthropic.com/oauth/code/callback")
    #expect(ClaudeOAuthConfig.scopes == "org:create_api_key user:profile user:inference")
}
