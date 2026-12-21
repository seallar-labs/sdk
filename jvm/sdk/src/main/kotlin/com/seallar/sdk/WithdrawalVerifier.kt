package com.seallar.sdk

import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.web3j.crypto.ECDSASignature
import org.web3j.crypto.Hash
import org.web3j.crypto.Keys
import org.web3j.crypto.Sign
import org.web3j.rlp.RlpDecoder
import org.web3j.rlp.RlpEncoder
import org.web3j.rlp.RlpList
import org.web3j.rlp.RlpString
import org.web3j.rlp.RlpType
import org.web3j.utils.Numeric
import java.math.BigInteger

private const val EIP1559_TYPE: Byte = 0x02
private const val UNSIGNED_LIMIT = 8192
private const val SIGNED_LIMIT = UNSIGNED_LIMIT + 80
private val erc20Transfer = Regex("a9059cbb0{24}[0-9a-f]{104}")

internal fun validateWithdrawal(originalBase64: String) {
    val transaction = standardBase64(originalBase64, 10924, "unsigned transaction")
    require(transaction.size <= UNSIGNED_LIMIT) { "Unsigned transaction exceeds 8192 bytes" }
    try {
        withdrawalFields(transaction, signed = false)
    } catch (_: Exception) {
        throw IllegalArgumentException("Expected a canonical unsigned EIP-1559 ERC-20 transfer")
    } catch (_: StackOverflowError) {
        throw IllegalArgumentException("Excessive transaction nesting")
    }
}

internal fun verifyWithdrawal(
    intent: WithdrawalIntent,
    result: SigningResult,
    trustedPublicKeyDerBase64: String,
): VerifiedWithdrawal {
    checkResponse(
        result.status == SigningStatus.COMPLETED && result.requestId == intent.requestId && result.keyId == intent.keyId,
        "unbound_signing_result",
    )
    val verified = verifyErc20Transaction(intent.originalBase64,
        result.receipt ?: throw protocolError("missing_signing_receipt"), trustedPublicKeyDerBase64)
    return VerifiedWithdrawal(intent.requestId, intent.keyId, verified.nonce, verified.sender,
        verified.transactionHash, verified.signedTransactionBase64)
}

internal data class VerifiedErc20Transaction(
    val nonce: BigInteger, val sender: String, val transactionHash: String, val signedTransactionBase64: String,
)

internal fun verifyErc20Transaction(
    originalBase64: String, receipt: ReceiptData, trustedPublicKeyDerBase64: String,
): VerifiedErc20Transaction {
    try {
        val pin = standardBase64(trustedPublicKeyDerBase64, 512, "public key pin")
        val returnedKey = responseBase64(receipt.publicKey, 512, "invalid_public_key")
        require(pin.contentEquals(returnedKey)) { "Public key does not match pin" }
        val expectedKey = decodeKey(pin)
        val original = standardBase64(originalBase64, 10924, "unsigned transaction")
        val evm = receipt.evm
        require(evm.text("unsigned_transaction") == originalBase64)
        require(evm.path("intent").text("raw") == originalBase64)
        val signedText = evm.text("signed_transaction")
        val signed = responseBase64(signedText, 11032, "invalid_signed_transaction")
        require(signed.size <= SIGNED_LIMIT)
        val fields = withdrawalFields(signed, signed = true)
        require(original.contentEquals(envelope(fields.take(9)))) { "Signed transaction differs from its unsigned request" }
        val digest = Hash.sha3(original)
        val hash = Numeric.toHexString(Hash.sha3(signed))
        require(evm.text("digest") == Numeric.toHexString(digest) && evm.text("transaction_hash") == hash)
        val parity = scalar(fields[9])
        require(parity == BigInteger.ZERO || parity == BigInteger.ONE)
        val embedded = ECDSASignature(scalar(fields[10]), scalar(fields[11]))
        val rawSignature = responseBase64(receipt.signature, 104, "invalid_receipt_signature")
        val returnedSignature = decodeSignature(rawSignature, receipt.signatureFormat).toCanonicalised()
        require(embedded.r.signum() > 0 && embedded.s.signum() > 0 && embedded.isCanonical)
        require(embedded.r == returnedSignature.r && embedded.s == returnedSignature.s)
        val recovered = Sign.recoverFromSignature(parity.toInt(), embedded, digest)
        require(recovered == expectedKey) { "Transaction signer does not match pin" }
        val sender = "0x" + Keys.getAddress(expectedKey)
        require(evm.text("sender") == sender)
        val nonce = scalar(fields[1])
        val declaredNonce = evm.path("intent").path("nonce")
        require((declaredNonce.isTextual || declaredNonce.isIntegralNumber) && declaredNonce.asText() == nonce.toString())
        return VerifiedErc20Transaction(nonce, sender, hash, signedText)
    } catch (_: Exception) {
        throw protocolError("receipt_verification_failed")
    } catch (_: StackOverflowError) {
        throw protocolError("receipt_verification_failed")
    }
}

private fun decodeKey(bytes: ByteArray): BigInteger {
    val info = SubjectPublicKeyInfo.getInstance(bytes)
    require(info.getEncoded(ASN1Encoding.DER).contentEquals(bytes))
    require(info.algorithm.parameters == SECObjectIdentifiers.secp256k1) { "Expected a named secp256k1 key" }
    val key = PublicKeyFactory.createKey(info) as ECPublicKeyParameters
    require(!key.q.isInfinity)
    return BigInteger(1, key.q.getEncoded(false).copyOfRange(1, 65))
}

private fun decodeSignature(bytes: ByteArray, format: String): ECDSASignature {
    if (format == "RAW") {
        require(bytes.size == 64)
        return ECDSASignature(BigInteger(1, bytes.copyOfRange(0, 32)), BigInteger(1, bytes.copyOfRange(32, 64)))
    }
    require(format == "DER")
    val sequence = ASN1Primitive.fromByteArray(bytes) as ASN1Sequence
    require(sequence.size() == 2 && sequence.getEncoded(ASN1Encoding.DER).contentEquals(bytes))
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).value
    val s = ASN1Integer.getInstance(sequence.getObjectAt(1)).value
    require(r.signum() > 0 && s.signum() > 0)
    return ECDSASignature(r, s)
}

private fun withdrawalFields(bytes: ByteArray, signed: Boolean): List<RlpType> {
    require(bytes.firstOrNull() == EIP1559_TYPE) { "Expected an EIP-1559 transaction" }
    val decoded = RlpDecoder.decode(bytes.copyOfRange(1, bytes.size)).values.single() as RlpList
    val fields = decoded.values
    require(fields.size == if (signed) 12 else 9)
    require(fields[8] is RlpList && (fields[8] as RlpList).values.isEmpty()) { "Expected an empty access list" }
    val numerics = listOf(0, 1, 2, 3, 4, 6)
    numerics.forEach { scalar(fields[it]) }
    require(scalar(fields[0]).signum() > 0 && scalar(fields[4]).signum() > 0)
    require(bytesAt(fields[5]).size == 20 && scalar(fields[6]) == BigInteger.ZERO)
    val data = bytesAt(fields[7])
    require(data.size == 68 && erc20Transfer.matches(Numeric.toHexStringNoPrefix(data)))
    require(envelope(fields).contentEquals(bytes)) { "Noncanonical transaction encoding" }
    return fields
}

private fun envelope(fields: List<RlpType>): ByteArray = byteArrayOf(EIP1559_TYPE) + RlpEncoder.encode(RlpList(fields))

private fun bytesAt(field: RlpType): ByteArray = (field as RlpString).bytes

private fun scalar(field: RlpType): BigInteger {
    val bytes = bytesAt(field)
    require(bytes.size <= 32 && (bytes.isEmpty() || bytes[0].toInt() != 0))
    return BigInteger(1, bytes)
}
