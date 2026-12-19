package com.seallar.sdk

import com.fasterxml.jackson.databind.ObjectMapper
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.net.URI
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Signature
import java.time.Clock
import java.util.Base64
import java.util.UUID

/**
 * RFC 9449 DPoP proofs for Seallar using a provisioned RFC 9964 ML-DSA-65 JCA signing key.
 * The JCA provider performs signing. Registration and private key custody belong to the caller.
 */
class MldsaDpopProofProvider private constructor(
    private val privateKey: PrivateKey,
    private val provider: Provider,
    publicKeyBytes: ByteArray,
    private val clock: Clock,
) : DpopProofProvider {
    private val encodedHeader = encode(
        mapper.writeValueAsBytes(
            mapOf(
                "typ" to "dpop+jwt",
                "alg" to ALGORITHM,
                "jwk" to mapOf("alg" to ALGORITHM, "kty" to "AKP", "pub" to encode(publicKeyBytes)),
            ),
        ),
    )

    override fun createProof(method: String, uri: URI, accessToken: String?): String {
        require(
            method in setOf("GET", "POST") && uri.scheme == "https" && uri.rawAuthority == "api.seallar.com" &&
                uri.rawQuery == null && uri.rawFragment == null &&
                (uri.rawPath == "/oauth/token" || uri.rawPath.startsWith("/v1/")),
        ) { "Invalid Seallar DPoP request URI" }
        require(
            if (uri.rawPath == "/oauth/token") method == "POST" && accessToken == null
            else !accessToken.isNullOrBlank(),
        ) { "Invalid DPoP token binding" }

        val claims = linkedMapOf<String, Any>(
            "htm" to method,
            "htu" to uri.toASCIIString(),
            "iat" to clock.instant().epochSecond,
            "jti" to UUID.randomUUID().toString(),
        )
        if (accessToken != null) {
            claims["ath"] = encode(MessageDigest.getInstance("SHA-256").digest(accessToken.toByteArray(UTF_8)))
        }

        val input = "$encodedHeader.${mapper.writeValueAsBytes(claims).let(::encode)}"
        val signer = Signature.getInstance(ALGORITHM, provider)
        signer.initSign(privateKey)
        signer.update(input.toByteArray(UTF_8))
        val signature = signer.sign()
        check(signature.size == SIGNATURE_LENGTH) { "Unexpected ML-DSA-65 signature length" }
        return "$input.${encode(signature)}"
    }

    companion object {
        private const val ALGORITHM = "ML-DSA-65"
        private const val SIGNATURE_LENGTH = 3309
        private val encoder = Base64.getUrlEncoder().withoutPadding()
        private val mapper = ObjectMapper()

        /** Construct from the already enrolled key pair and a compatible JCA provider. */
        @JvmStatic
        fun create(privateKey: PrivateKey, publicKey: PublicKey, provider: Provider): MldsaDpopProofProvider {
            val spki = SubjectPublicKeyInfo.getInstance(publicKey.encoded)
            val publicBytes = spki.publicKeyData.octets
            require(
                spki.algorithm.algorithm == NISTObjectIdentifiers.id_ml_dsa_65 &&
                    spki.algorithm.parameters == null && publicBytes.size == 1952,
            ) { "The registered JCA public key must be pure ML-DSA-65" }
            return MldsaDpopProofProvider(privateKey, provider, publicBytes, Clock.systemUTC())
        }

        private fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)
    }
}
