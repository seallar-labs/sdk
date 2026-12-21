package com.seallar.sdk

import com.fasterxml.jackson.databind.JsonNode
import java.io.IOException
import java.math.BigInteger
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.Collections
import java.util.HexFormat

/** The exact unsigned EIP-1559 withdrawal as retained by the integrating application. */
class WithdrawalIntent private constructor(
    val requestId: String,
    val keyId: String,
    val originalBase64: String,
) {
    companion object {
        @JvmStatic
        fun of(requestId: String, keyId: String, originalBase64: String): WithdrawalIntent {
            validateId(requestId, "request ID")
            validateId(keyId, "key ID")
            validateWithdrawal(originalBase64)
            return WithdrawalIntent(requestId, keyId, originalBase64)
        }
    }
}

/** An approval signature already issued by a registered approver for this round. */
class ApprovalSignature(val approverId: String, val signatureBase64: String) {
    init {
        validateId(approverId, "approver ID")
        standardBase64(signatureBase64, 66476, "approval signature")
    }
}

/** A withdrawal and the collected approvals from one approval challenge. */
class ApprovedWithdrawal private constructor(
    val intent: WithdrawalIntent,
    val expiresAtEpochSeconds: Long,
    signatures: List<ApprovalSignature>,
) {
    val signatures: List<ApprovalSignature> = Collections.unmodifiableList(ArrayList(signatures))

    companion object {
        @JvmStatic
        fun of(intent: WithdrawalIntent, expiresAtEpochSeconds: Long, signatures: List<ApprovalSignature>): ApprovedWithdrawal {
            require(expiresAtEpochSeconds > 0) { "Invalid approval expiry" }
            require(signatures.size in 1..8) { "Expected 1 to 8 approval signatures" }
            require(signatures.map { it.approverId }.toSet().size == signatures.size) { "Duplicate approver ID" }
            return ApprovedWithdrawal(intent, expiresAtEpochSeconds, signatures)
        }
    }
}

/** An ERC-20 transfer with the policy and quota proofs issued for its enrolled wallet. */
class QuotaWalletIntent private constructor(
    val walletId: String,
    val requestId: String,
    val businessId: String,
    val unsignedTransactionBase64: String,
    val quotaRoot: String,
    private val fields: JsonNode,
) {
    /** SHA-256 of the exact JSON envelope that the SDK submits, available before dispatch. */
    val requestBodySha256: String = sha256Hex(SeallarClient.mapper.writeValueAsBytes(requestPayload()))

    internal fun requestPayload(): Map<String, Any> = mapOf(
        "target" to mapOf("kind" to "wallet", "id" to walletId),
        "action" to "sign", "intent" to fields,
    )

    companion object {
        @JvmStatic
        fun of(walletId: String, intentJson: ByteArray): QuotaWalletIntent {
            validateId(walletId, "wallet ID")
            require(intentJson.size in 1..512 * 1024) { "Invalid quota intent size" }
            val fields = try {
                SeallarClient.mapper.readTree(intentJson)
            } catch (_: IOException) {
                throw IllegalArgumentException("Expected one quota intent JSON object")
            }
            require(fields != null && fields.isObject) { "Expected one quota intent JSON object" }
            val request = requiredIntentText(fields, "request_id")
            val business = requiredIntentText(fields, "business_id")
            val transaction = requiredIntentText(fields, "unsigned_transaction")
            val root = requiredIntentText(fields, "policy_root")
            validateId(request, "request ID")
            validateId(business, "business ID")
            validateWithdrawal(transaction)
            require(lowerSha256.matches(root) && fields.path("policy_proof").isObject &&
                fields.path("quota_proof").isObject && fields.path("algorithm").textValue() == "NONE_WITH_ECDSA" &&
                fields.path("signature_type").textValue() == "DER") { "Invalid ERC-20 quota intent" }
            return QuotaWalletIntent(walletId, request, business, transaction, root, fields)
        }

        private fun requiredIntentText(fields: JsonNode, field: String): String =
            requireNotNull(fields.path(field).textValue()) { "Expected text for $field" }
    }
}

/** Durable status for the exact enrolled wallet, request, and business ID. */
class QuotaWalletStatus internal constructor(
    val walletId: String,
    val requestId: String,
    val businessId: String,
    val quotaRoot: String,
    val namespace: String,
    val fingerprint: String,
    val status: SigningStatus,
    internal val receipt: ReceiptData?,
)

/** Completed ERC-20 quota receipt checked against the original intent and the enrolled public key. */
class VerifiedQuotaWallet internal constructor(
    val walletId: String,
    val requestId: String,
    val businessId: String,
    val nonce: BigInteger,
    val sender: String,
    val transactionHash: String,
    val signedTransactionBase64: String,
    val receiptBindingSha256: String,
)

internal enum class SigningEnvironment(val headerValue: String) {
    PRODUCTION("production"), SANDBOX("sandbox"),
}

/** A short-lived access token for the registered authentication method and signing environment. */
class OAuthToken @JvmOverloads internal constructor(
    internal val accessToken: String,
    val tokenType: String,
    val expiresAt: Instant,
    scopes: Set<String>,
    internal val environment: SigningEnvironment = SigningEnvironment.PRODUCTION,
) {
    val scopes: Set<String> = Collections.unmodifiableSet(LinkedHashSet(scopes))
}

/** Enrollment information returned for a key. Compare it to the trusted onboarding record. */
class KeyDescriptor internal constructor(
    val keyId: String,
    val publicKeyDerBase64: String,
    val algorithm: String,
    val signatureFormat: String,
    val approvalRequired: Boolean,
    val maxIntentBytes: Int,
)

/** An expiring challenge for one approval round. */
class ApprovalChallenge internal constructor(
    val protocol: String,
    val expiresAtEpochSeconds: Long,
    val digestBase64: String,
)

/** A state observable by reading a signing request in the ledger. */
enum class SigningStatus { RESERVED, SUBMITTED, UNKNOWN, FAILED, COMPLETED }

/** Result as reported by the API. Verify a completed result before forwarding it. */
class SigningResult @JvmOverloads internal constructor(
    val requestId: String,
    val keyId: String,
    val status: SigningStatus,
    internal val receipt: ReceiptData?,
    internal val environment: SigningEnvironment = SigningEnvironment.PRODUCTION,
)

internal class ReceiptData(
    val signature: String,
    val signatureFormat: String,
    val publicKey: String,
    val evm: com.fasterxml.jackson.databind.JsonNode,
)

/** Signature and original request binding verified with the caller's trusted key. */
class VerifiedWithdrawal internal constructor(
    val requestId: String,
    val keyId: String,
    val nonce: BigInteger,
    val sender: String,
    val transactionHash: String,
    val signedTransactionBase64: String,
)

/** Seallar request problem with bounded machine-readable fields. HTTP status 0 means no usable response. */
open class SeallarException internal constructor(
    val statusCode: Int,
    val code: String,
    message: String,
) : RuntimeException(message)

/** A submission may have reached the service. Retain the original ID and look up its status. */
class SubmissionUncertainException internal constructor(
    val requestId: String,
    statusCode: Int,
    code: String,
) : SeallarException(statusCode, code, "Signing outcome requires status lookup for the original request ID")

private val identifier = Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
internal val lowerSha256 = Regex("[0-9a-f]{64}")

internal fun sha256Hex(value: ByteArray): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value))

internal fun validateId(value: String, label: String) {
    require(identifier.matches(value)) { "Invalid $label" }
}

internal fun standardBase64(value: String, maxEncodedLength: Int, label: String): ByteArray {
    require(value.length in 4..maxEncodedLength) { "Invalid $label length" }
    val bytes = try {
        Base64.getDecoder().decode(value)
    } catch (_: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid Base64 for $label")
    }
    require(Base64.getEncoder().encodeToString(bytes) == value) { "Noncanonical Base64 for $label" }
    return bytes
}
