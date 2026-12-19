package com.seallar.sdk

import com.fasterxml.jackson.databind.ObjectMapper
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.net.URI
import java.nio.charset.StandardCharsets.UTF_8
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64

class MldsaDpopProofProviderTest {
    @Test
    fun `JCA signs RFC 9964 JOSE proofs with the registered public key and exact target`() {
        val provider = BouncyCastleProvider()
        val pair = KeyPairGenerator.getInstance("ML-DSA-65", provider).generateKeyPair()
        val proofs = MldsaDpopProofProvider.create(pair.private, pair.public, provider)
        val uri = URI("https://api.seallar.com/v1/signing-keys/example-key")
        val accessToken = "synthetic-access-token"
        val segments = proofs.createProof("GET", uri, accessToken).split('.')
        assertEquals(3, segments.size)
        val decoder = Base64.getUrlDecoder()
        val json = ObjectMapper()
        val header = json.readTree(decoder.decode(segments[0]))
        assertEquals("dpop+jwt", header.path("typ").asText())
        assertEquals("ML-DSA-65", header.path("alg").asText())
        val jwk = header.path("jwk")
        assertEquals("AKP", jwk.path("kty").asText())
        assertArrayEquals(
            SubjectPublicKeyInfo.getInstance(pair.public.encoded).publicKeyData.octets,
            decoder.decode(jwk.path("pub").asText()),
        )
        val claims = json.readTree(decoder.decode(segments[1]))
        assertEquals(uri.toASCIIString(), claims.path("htu").asText())
        assertEquals("GET", claims.path("htm").asText())
        assertArrayEquals(
            MessageDigest.getInstance("SHA-256").digest(accessToken.toByteArray(UTF_8)),
            decoder.decode(claims.path("ath").asText()),
        )
        val verifier = Signature.getInstance("ML-DSA-65", provider)
        verifier.initVerify(pair.public)
        verifier.update("${segments[0]}.${segments[1]}".toByteArray(UTF_8))
        assertTrue(verifier.verify(decoder.decode(segments[2])))
        val second = proofs.createProof("GET", uri, accessToken).split('.')
        val freshClaims = json.readTree(decoder.decode(second[1]))
        assertNotEquals(claims.path("jti").asText(), freshClaims.path("jti").asText())
        val tokenProof = proofs.createProof("POST", URI("https://api.seallar.com/oauth/token"), null).split('.')
        assertTrue(json.readTree(decoder.decode(tokenProof[1])).path("ath").isMissingNode)
        assertThrows(IllegalArgumentException::class.java) {
            proofs.createProof("GET", URI("https://seallar.com/v1/signing-keys/example-key"), accessToken)
        }
    }
}
