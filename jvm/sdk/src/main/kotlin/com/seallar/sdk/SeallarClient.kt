package com.seallar.sdk

import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.StreamReadConstraints
import com.fasterxml.jackson.core.StreamReadFeature
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.IOException
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Clock
import java.time.Duration
import java.util.Base64

/**
 * Client for the enrolled ERC-20 signing contract at https://api.seallar.com.
 * A client submits each write once. The application owns durable request IDs and nonce reservations.
 */
class SeallarClient private constructor(
    private val transport: Transport,
    private val proofProvider: DpopProofProvider?,
    private val environment: SigningEnvironment,
    private val timeout: Duration,
    private val clock: Clock,
) {
    companion object {
        private const val ORIGIN = "https://api.seallar.com"
        private val compactJws = Regex("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
        private const val APPROVAL_PROTOCOL = "seallar-sandbox/application-approval/v1"
        internal val mapper = ObjectMapper(
            JsonFactory.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .streamReadConstraints(
                    StreamReadConstraints.builder().maxNestingDepth(24).maxStringLength(RESPONSE_LIMIT).build(),
                )
                .build(),
        ).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)

        /** Configures the canonical host and one registered authentication binding. */
        @JvmStatic fun builder(): Builder = Builder()
    }

    /** Configuration for a registered DPoP signer or externally compatible PQ mTLS transport. */
    class Builder internal constructor() {
        private var transport: Transport? = null
        private var proofs: DpopProofProvider? = null
        private var mtls = false
        private var environment = SigningEnvironment.PRODUCTION
        private var timeout = Duration.ofSeconds(15)
        private var clock = Clock.systemUTC()

        /** Use a provisioned signer for fresh ML-DSA-65 DPoP proofs. */
        fun withDpopProofProvider(provider: DpopProofProvider): Builder = apply {
            require(!mtls) { "Select exactly one authentication binding" }
            proofs = provider
        }

        /** Use a caller-owned HTTP transport without redirects, automatic write retries or credential forwarding. */
        fun withDpopTransport(http: Transport): Builder = apply {
            require(!mtls) { "Select exactly one authentication binding" }
            transport = http
        }

        /** Use a transport provisioned for the Seallar PQ mTLS ingress and registered client certificate. */
        fun withMtlsTransport(http: Transport): Builder = apply {
            require(proofs == null && transport == null && !mtls) { "Select exactly one authentication binding" }
            transport = http
            mtls = true
        }

        /** Use the PQ mTLS transport enrolled for an isolated signing sandbox. */
        fun withSandboxMtlsTransport(http: PqMtlsTransport): Builder = apply {
            withMtlsTransport(http)
            environment = SigningEnvironment.SANDBOX
        }

        /** Deadline for one request, including response receipt. */
        fun requestTimeout(value: Duration): Builder = apply {
            require(value >= Duration.ofMillis(1) && value <= Duration.ofMinutes(5)) { "Request timeout out of range" }
            timeout = value
        }

        internal fun withClock(value: Clock) = apply { clock = value }

        fun build(): SeallarClient {
            require(mtls || proofs != null) { "Configure the registered authentication binding" }
            val http = transport ?: JdkTransport(
                HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(minOf(Duration.ofSeconds(10), timeout)).build(),
            )
            return SeallarClient(http, proofs, environment, timeout, clock)
        }
    }

    /** Exchange a provisioned client credential for an access token. */
    @JvmOverloads
    fun issueToken(clientId: String, clientSecret: String, scope: String = "read sign"): OAuthToken {
        validateId(clientId, "OAuth client ID")
        require(clientSecret.isNotEmpty() && clientSecret.length <= 120 && clientSecret.all { it in '!'..'~' }) {
            "Invalid OAuth client secret"
        }
        val requested = parseScopes(scope)
        val basic = Base64.getEncoder().encodeToString("$clientId:$clientSecret".toByteArray(UTF_8))
        require(basic.length <= 160) { "OAuth credentials exceed the client authentication limit" }
        val path = "/oauth/token"
        val uri = URI.create(ORIGIN + path)
        val headers = linkedMapOf("Authorization" to "Basic $basic")
        proofProvider?.let { headers["DPoP"] = proof(it, "POST", uri, null) }
        val body = "grant_type=client_credentials&scope=" + URLEncoder.encode(scope, UTF_8)
        val request = request("POST", uri, headers, body.toByteArray(UTF_8), "application/x-www-form-urlencoded")
        val response = accept(request, expectedCodes = setOf(200))
        val token = response.text("access_token")
        validHeaderToken(token, "invalid_access_token")
        val tokenType = response.text("token_type")
        checkResponse(tokenType == if (proofProvider != null) "DPoP" else "Bearer", "unexpected_token_binding")
        val lifetime = response.positiveLong("expires_in")
        checkResponse(lifetime <= 300, "invalid_token_lifetime")
        val granted = try {
            parseScopes(response.text("scope"))
        } catch (_: IllegalArgumentException) {
            throw protocolError("unexpected_token_scopes")
        }
        checkResponse(requested == granted, "unexpected_token_scopes")
        return OAuthToken(token, tokenType, clock.instant().plusSeconds(lifetime), granted, environment)
    }

    /** Fetch an enrolled key descriptor. The caller pins its invitation key separately. */
    fun readKey(token: OAuthToken, keyId: String): KeyDescriptor =
        key(call(token, "GET", "/v1/signing-keys/" + checkedId(keyId), "read"), keyId)

    /** Activate a key using its separate, provisioned activation token. */
    fun activateKey(token: OAuthToken, keyId: String, activationToken: String): KeyDescriptor {
        require(activationToken.isNotBlank() && activationToken.length <= 960) { "Invalid activation token" }
        val payload = mapOf("activation_token" to activationToken)
        check(mapper.writeValueAsBytes(payload).size <= 1024) { "Activation request exceeds size limit" }
        return key(call(token, "POST", "/v1/signing-keys/" + checkedId(keyId) + "/activate", "sign", payload), keyId)
    }

    /** Request a challenge before gathering the externally produced approvals. */
    fun requestApproval(token: OAuthToken, intent: WithdrawalIntent): ApprovalChallenge {
        val payload = mapOf("request_id" to intent.requestId, "key_id" to intent.keyId, "intent" to intent.originalBase64)
        val response = call(token, "POST", "/v1/approval-challenges", "sign", payload).data()
        val protocol = response.text("protocol")
        val digest = response.text("digest_b64")
        checkResponse(protocol == APPROVAL_PROTOCOL, "unexpected_approval_protocol")
        checkResponse(responseBase64(digest, 44, "invalid_approval_digest").size == 32, "invalid_approval_digest")
        return ApprovalChallenge(protocol, response.positiveLong("expires_at"), digest)
    }

    /** Submit the exact original intent and external approvals once. On uncertainty call status with that same intent. */
    fun submit(token: OAuthToken, approved: ApprovedWithdrawal): SigningResult {
        require(approved.expiresAtEpochSeconds > clock.instant().epochSecond) { "Approval expired before submission" }
        val original = approved.intent
        val payload = mapOf(
            "target" to mapOf("kind" to "key", "id" to original.keyId),
            "action" to "sign",
            "intent" to mapOf(
                "request_id" to original.requestId,
                "original" to original.originalBase64,
                "approval" to mapOf(
                    "expires_at" to approved.expiresAtEpochSeconds,
                    "signatures" to approved.signatures.map {
                        mapOf("approver_id" to it.approverId, "signature" to it.signatureBase64)
                    },
                ),
            ),
        )
        val outgoing = authorizationRequest(token, "POST", "/v1/signing-requests", "sign", payload)
        try {
            val response = accept(outgoing, expectedCodes = setOf(200, 202))
            val result = signingResult(response, original)
            checkResponse(
                result.status == SigningStatus.COMPLETED || result.status == SigningStatus.SUBMITTED,
                "unexpected_submission_status",
            )
            return result
        } catch (e: SeallarException) {
            if (e.statusCode == 0 || e.statusCode >= 500 || e.statusCode in 200..399 ||
                e.code == "execution_unknown" || e.code == "operation_or_nonce_conflict") {
                throw SubmissionUncertainException(original.requestId, e.statusCode, e.code)
            }
            throw e
        }
    }

    /** Read one durable status using the original request ID and validate its key binding. */
    fun status(token: OAuthToken, intent: WithdrawalIntent): SigningResult = signingResult(
        call(token, "GET", "/v1/signing-requests/" + intent.requestId, "read"),
        intent,
    )

    /** Submit one enrolled sandbox quota request. Use quotaWalletStatus for its durable receipt. */
    fun submitQuotaWallet(token: OAuthToken, intent: QuotaWalletIntent) {
        require(environment == SigningEnvironment.SANDBOX) { "Sandbox PQ mTLS client required" }
        val outgoing = authorizationRequest(token, "POST", "/v1/signing-requests", "sign", intent.requestPayload())
        try {
            quotaReceipt(accept(outgoing, expectedCodes = setOf(200)).data(), intent)
        } catch (e: SeallarException) {
            if (e.statusCode == 0 || e.statusCode >= 500 || e.statusCode in 200..399 ||
                e.code in setOf("unknown_outcome", "in_flight", "conflict")) {
                throw SubmissionUncertainException(intent.requestId, e.statusCode, e.code)
            }
            throw e
        }
    }

    /** Read the same quota operation, including after a missing submit response. This is a GET only. */
    fun quotaWalletStatus(token: OAuthToken, intent: QuotaWalletIntent): QuotaWalletStatus {
        require(environment == SigningEnvironment.SANDBOX) { "Sandbox PQ mTLS client required" }
        val data = call(token, "GET", "/v1/signing-requests/" + intent.requestId + "?target=wallet", "read").data()
        val recorded = data.path("request")
        checkResponse(data.text("request_id") == intent.requestId && data.text("business_id") == intent.businessId &&
            data.path("quota_managed").takeIf { it.isBoolean }?.booleanValue() == true &&
            recorded.text("wallet") == intent.walletId && recorded.text("request_id") == intent.requestId &&
            recorded.text("business_id") == intent.businessId && recorded.text("policy_root") == intent.quotaRoot &&
            recorded.text("unsigned_transaction") == intent.unsignedTransactionBase64, "mismatched_quota_operation")
        val hash = data.text("fingerprint")
        checkResponse(lowerSha256.matches(hash), "invalid_quota_fingerprint")
        val status = SigningStatus.entries.find { it.name == data.text("status") }
            ?: throw protocolError("invalid_signing_status")
        val receipt = if (status == SigningStatus.COMPLETED) quotaReceipt(data.path("result"), intent) else null
        return QuotaWalletStatus(intent.walletId, intent.requestId, intent.businessId, intent.quotaRoot,
            data.text("namespace"), hash, status, receipt)
    }

    /** Verify a completed quota receipt with the separately trusted derived signing key. */
    fun verifyCompletedQuotaWallet(
        intent: QuotaWalletIntent, result: QuotaWalletStatus, trustedPublicKeyDerBase64: String,
    ): VerifiedQuotaWallet {
        checkResponse(environment == SigningEnvironment.SANDBOX && result.status == SigningStatus.COMPLETED &&
            result.walletId == intent.walletId && result.requestId == intent.requestId &&
            result.businessId == intent.businessId && result.quotaRoot == intent.quotaRoot, "unbound_quota_result")
        val receipt = result.receipt ?: throw protocolError("missing_signing_receipt")
        val verified = verifyErc20Transaction(intent.unsignedTransactionBase64, receipt, trustedPublicKeyDerBase64)
        val binding = listOf(intent.requestId, intent.businessId, result.fingerprint, verified.transactionHash,
            sha256Hex(Base64.getDecoder().decode(intent.unsignedTransactionBase64)),
            sha256Hex(Base64.getDecoder().decode(trustedPublicKeyDerBase64)),
            sha256Hex(receipt.signature.toByteArray(US_ASCII))).joinToString("\n")
        return VerifiedQuotaWallet(intent.walletId, intent.requestId, intent.businessId, verified.nonce,
            verified.sender, verified.transactionHash, verified.signedTransactionBase64, sha256Hex(binding.toByteArray(US_ASCII)))
    }

    private fun quotaReceipt(data: JsonNode, intent: QuotaWalletIntent): ReceiptData {
        val authorization = data.path("authorization")
        val evm = data.path("evm")
        checkResponse(data.text("request_id") == intent.requestId && data.text("algorithm") == "NONE_WITH_ECDSA" &&
            data.text("format") == "DER" && authorization.text("schema") == "issuance-quota.v1" &&
            authorization.text("root") == intent.quotaRoot && evm.text("unsigned_transaction") == intent.unsignedTransactionBase64,
            "invalid_quota_receipt")
        return ReceiptData(data.text("signature"), "DER", data.text("public_key_der"), evm)
    }

    /** Verify a completed receipt against the exact withdrawal and the trusted enrollment public key. */
    fun verifyCompleted(
        intent: WithdrawalIntent,
        result: SigningResult,
        trustedPublicKeyDerBase64: String,
    ): VerifiedWithdrawal {
        checkResponse(result.environment == environment, "environment_mismatch")
        return verifyWithdrawal(intent, result, trustedPublicKeyDerBase64)
    }

    private fun call(
        token: OAuthToken, method: String, path: String, scope: String, payload: Map<String, Any>? = null,
    ): JsonNode = accept(authorizationRequest(token, method, path, scope, payload), expectedCodes = setOf(200))

    private fun authorizationRequest(
        token: OAuthToken, method: String, path: String, scope: String, payload: Map<String, Any>?,
    ): TransportRequest {
        require(scope in token.scopes && clock.instant().isBefore(token.expiresAt)) { "Valid $scope access token required" }
        require(token.environment == environment) { "Access token environment does not match" }
        val binding = if (proofProvider == null) "Bearer" else "DPoP"
        require(token.tokenType == binding) { "Access token authentication binding does not match" }
        val uri = URI.create(ORIGIN + path)
        val headers = linkedMapOf("Authorization" to "$binding ${token.accessToken}")
        proofProvider?.let { headers["DPoP"] = proof(it, method, uri, token.accessToken) }
        val body = if (payload == null) byteArrayOf() else mapper.writeValueAsBytes(payload)
        return request(method, uri, headers, body, if (payload == null) null else "application/json")
    }

    private fun request(
        method: String, uri: URI, auth: Map<String, String>, body: ByteArray, contentType: String?,
    ): TransportRequest {
        val headers = linkedMapOf(
            "X-Seallar-Environment" to environment.headerValue,
            "Accept" to "application/json, application/problem+json",
        )
        headers.putAll(auth)
        if (contentType != null) headers["Content-Type"] = contentType
        return TransportRequest(method, uri, headers, body, timeout)
    }

    private fun accept(request: TransportRequest, expectedCodes: Set<Int>): JsonNode {
        val response = try {
            transport.exchange(request)
        } catch (_: IOException) {
            throw protocolError("transport_failure")
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw protocolError("interrupted")
        }
        checkResponse(response.uri == request.uri && response.statusCode in 100..599, "unexpected_response_target")
        checkResponse(response.headerValues("X-Seallar-Environment") == listOf(environment.headerValue), "environment_mismatch")
        val bytes = response.body
        checkResponse(bytes.size <= RESPONSE_LIMIT, "response_too_large")
        val json = try {
            mapper.readTree(bytes)?.takeIf { it.isObject }
        } catch (_: IOException) {
            null
        }
        if (response.statusCode !in expectedCodes) {
            val problemCode = json?.path("code")?.takeIf { it.isTextual }?.asText()
                ?: json?.path("error")?.takeIf { it.isTextual }?.asText()
            val code = problemCode?.takeIf { it.matches(Regex("[a-z][a-z0-9_]{0,63}")) } ?: "unexpected_http_status"
            throw SeallarException(response.statusCode, code, "Seallar request failed with HTTP ${response.statusCode} ($code)")
        }
        val contentType = response.headerValues("Content-Type").singleOrNull()?.substringBefore(';')?.trim()
        checkResponse(contentType.equals("application/json", ignoreCase = true) && json != null, "invalid_response_json")
        return json!!
    }

    private fun key(response: JsonNode, keyId: String): KeyDescriptor {
        val data = response.data()
        checkResponse(data.text("key_id") == keyId, "key_id_mismatch")
        val algorithm = data.text("algorithm")
        val format = data.text("signature_format")
        val publicKey = data.text("public_key_der")
        checkResponse(algorithm == "NONE_WITH_ECDSA" && format in setOf("RAW", "DER"), "unexpected_signature_format")
        responseBase64(publicKey, 512, "invalid_public_key")
        checkResponse(data.path("approval_required").isBoolean && data.path("approval_required").booleanValue(), "approval_policy_mismatch")
        val max = data.positiveLong("max_intent_bytes")
        checkResponse(max <= 8192, "invalid_key_intent_limit")
        return KeyDescriptor(keyId, publicKey, algorithm, format, true, max.toInt())
    }

    private fun signingResult(response: JsonNode, intent: WithdrawalIntent): SigningResult {
        val data = response.data()
        checkResponse(data.text("request_id") == intent.requestId && data.text("key_id") == intent.keyId, "mismatched_operation")
        val status = SigningStatus.entries.find { it.name == data.text("status") } ?: throw protocolError("invalid_signing_status")
        val receipt = if (status == SigningStatus.COMPLETED) {
            checkResponse(data.text("algorithm") == "NONE_WITH_ECDSA", "unexpected_signature_algorithm")
            val format = data.text("signature_format")
            val evm = data.path("evm")
            checkResponse(format in setOf("RAW", "DER") && evm.isObject, "invalid_signing_receipt")
            ReceiptData(data.text("signature"), format, data.text("public_key_der"), evm)
        } else {
            null
        }
        return SigningResult(intent.requestId, intent.keyId, status, receipt, environment)
    }

    private fun proof(provider: DpopProofProvider, method: String, uri: URI, access: String?): String {
        val proof = try {
            provider.createProof(method, uri, access)
        } catch (_: Exception) {
            throw protocolError("dpop_proof_unavailable")
        }
        checkResponse(proof.length <= 12288 && compactJws.matches(proof), "invalid_dpop_proof")
        return proof
    }
}

private fun checkedId(id: String): String = id.also { validateId(it, "key ID") }

private fun parseScopes(scope: String): Set<String> {
    val parts = scope.split(' ')
    require(parts.all { it == "read" || it == "sign" } && parts.size == parts.toSet().size) { "Invalid scopes" }
    return parts.toSet()
}

private fun validHeaderToken(value: String, code: String) =
    checkResponse(value.length in 1..16384 && value.all { it in '!'..'~' }, code)

internal fun protocolError(code: String): SeallarException = SeallarException(0, code, "Seallar response or transport error ($code)")

internal fun checkResponse(valid: Boolean, code: String) {
    if (!valid) throw protocolError(code)
}

private fun JsonNode.data(): JsonNode = path("data").also { checkResponse(it.isObject, "missing_response_data") }

internal fun JsonNode.text(field: String): String {
    val node = path(field)
    checkResponse(node.isTextual && node.textValue().isNotEmpty(), "invalid_response_field")
    return node.textValue()
}

private fun JsonNode.positiveLong(field: String): Long {
    val node = path(field)
    checkResponse(node.isIntegralNumber && node.canConvertToLong() && node.longValue() > 0, "invalid_response_field")
    return node.longValue()
}

internal fun responseBase64(value: String, max: Int, code: String): ByteArray = try {
    standardBase64(value, max, "response bytes")
} catch (_: IllegalArgumentException) {
    throw protocolError(code)
}
