package com.seallar.sdk

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTimeout
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.IOException
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

@EnabledOnOs(OS.LINUX, OS.MAC)
class PqMtlsTransportTest {
    @TempDir
    lateinit var directory: Path

    private val json = ObjectMapper()
    private val tls = mapOf(
        "version" to "TLS 1.3", "curve" to "X25519MLKEM768", "alpn" to "http/1.1", "server_key" to "ML-DSA-65",
        "client_key" to "ML-DSA-65", "verified_name" to "api.seallar.com",
    )

    @ParameterizedTest
    @ValueSource(strings = ["production", "sandbox"])
    fun `subprocess failure after one signing write leaves the original ID readable and verifiable`(environment: String) {
        val fixture = json.readTree(javaClass.getResourceAsStream("/withdrawal-example.json"))
        val intent = WithdrawalIntent.of(
            fixture.path("request_id").asText(), fixture.path("key_id").asText(), fixture.path("original").asText(),
        )
        val helper = executable(
            """
            payload=${'$'}(/bin/cat)
            printf '%s\n' "${'$'}payload" >> "${'$'}0.log"
            case "${'$'}payload" in
                *'"path":"/oauth/token"'*) exec /bin/cat "${'$'}0.token" ;;
                *'"method":"POST"'*) exit 1 ;;
                *) exec /bin/cat "${'$'}0.receipt" ;;
            esac
            """.trimIndent(),
        )
        Files.writeString(
            helper.resolveSibling("helper.token"),
            reply(
                """{"access_token":"fixture-token","token_type":"Bearer","expires_in":300,"scope":"read sign"}""",
                environment = environment,
            ),
        )
        Files.writeString(helper.resolveSibling("helper.receipt"), reply(fixture.path("receipt").toString(), environment = environment))
        val sandbox = environment == "sandbox"
        val client = client(helper, sandbox)
        val token = client.issueToken("fixture-client", "fixture-secret")
        val approved = ApprovedWithdrawal.of(intent, 1_800_000_120, listOf(ApprovalSignature("test-approver", "QQ==")))

        val uncertain = assertThrows(SubmissionUncertainException::class.java) { client.submit(token, approved) }
        assertEquals(intent.requestId, uncertain.requestId)
        val result = client.status(token, intent)
        val trustedKey = fixture.path("registered_public_key_der").asText()
        val verified = client.verifyCompleted(intent, result, trustedKey)
        assertEquals(intent.requestId, verified.requestId)
        val otherEnvironment = client(helper, !sandbox)
        assertThrows(IllegalArgumentException::class.java) { otherEnvironment.status(token, intent) }
        assertEquals("environment_mismatch", assertThrows(SeallarException::class.java) {
            otherEnvironment.verifyCompleted(intent, result, trustedKey)
        }.code)

        val exchanges = Files.readAllLines(helper.resolveSibling("helper.log")).map { json.readTree(it) }
        assertEquals(
            listOf("POST /oauth/token", "POST /v1/signing-requests", "GET /v1/signing-requests/${intent.requestId}"),
            exchanges.map { "${it.path("method").asText()} ${it.path("path").asText()}" },
        )
        assertEquals(listOf(environment, environment, environment), exchanges.map {
            it.path("headers").path("X-Seallar-Environment").asText()
        })
        val submission = json.readTree(Base64.getDecoder().decode(exchanges[1].path("body").asText()))
        assertEquals(intent.originalBase64, submission.path("intent").path("original").asText())
    }

    @Test
    fun `quota response loss preserves the one wallet submission and reads the bound receipt`() {
        val fixture = json.readTree(javaClass.getResourceAsStream("/withdrawal-example.json"))
        val wallet = "quota-wallet"
        val root = "2".repeat(64)
        val request = json.createObjectNode().put("request_id", fixture.path("request_id").asText())
            .put("business_id", "business-1").put("unsigned_transaction", fixture.path("original").asText())
            .put("algorithm", "NONE_WITH_ECDSA").put("signature_type", "DER").put("policy_root", root)
        request.putObject("quota_proof")
        request.putObject("policy_proof")
        val input = QuotaWalletIntent.of(wallet, json.writeValueAsBytes(request))
        val helper = executable(
            """
            payload=${'$'}(/bin/cat)
            printf '%s\n' "${'$'}payload" >> "${'$'}0.log"
            case "${'$'}payload" in
                *'"path":"/oauth/token"'*) exec /bin/cat "${'$'}0.token" ;;
                *'"method":"POST"'*) exit 1 ;;
                *) exec /bin/cat "${'$'}0.receipt" ;;
            esac
            """.trimIndent(),
        )
        Files.writeString(helper.resolveSibling("helper.token"), reply(
            """{"access_token":"fixture-token","token_type":"Bearer","expires_in":300,"scope":"read sign"}""",
            environment = "sandbox",
        ))
        val nativeReceipt = fixture.path("receipt").path("data").deepCopy<ObjectNode>()
        nativeReceipt.remove(listOf("key_id", "status", "signature_format"))
        nativeReceipt.put("format", "DER")
        nativeReceipt.putObject("authorization").put("schema", "issuance-quota.v1").put("root", root)
        val status = json.createObjectNode()
        val operation = status.putObject("data").put("request_id", input.requestId).put("business_id", input.businessId)
            .put("namespace", "sandbox-tenant").put("quota_managed", true).put("fingerprint", "3".repeat(64))
            .put("status", "COMPLETED")
        operation.set<ObjectNode>("request", request.deepCopy().put("wallet", wallet))
        operation.set<ObjectNode>("result", nativeReceipt)
        val receiptFile = helper.resolveSibling("helper.receipt")
        Files.writeString(receiptFile, reply(status.toString(), environment = "sandbox"))

        val client = client(helper, true)
        val token = client.issueToken("fixture-client", "fixture-secret")
        val uncertain = assertThrows(SubmissionUncertainException::class.java) { client.submitQuotaWallet(token, input) }
        assertEquals(input.requestId, uncertain.requestId)
        val result = client.quotaWalletStatus(token, input)
        assertEquals("sandbox-tenant", result.namespace)
        assertEquals("3".repeat(64), result.fingerprint)
        assertEquals(SigningStatus.COMPLETED, result.status)
        val verified = client.verifyCompletedQuotaWallet(input, result, fixture.path("registered_public_key_der").asText())
        assertEquals(wallet, verified.walletId)
        assertEquals("business-1", verified.businessId)
        assertEquals(nativeReceipt.path("evm").path("transaction_hash").asText(), verified.transactionHash)
        assertEquals("ca995805c6ae40dd0696a443349e860cf99ced3e123598aaa18f521b46eed1bc", verified.receiptBindingSha256)

        val exchanges = Files.readAllLines(helper.resolveSibling("helper.log")).map { json.readTree(it) }
        assertEquals(listOf("POST /oauth/token", "POST /v1/signing-requests",
            "GET /v1/signing-requests/${input.requestId}?target=wallet"), exchanges.map {
            "${it.path("method").asText()} ${it.path("path").asText()}"
        })
        val wireBody = Base64.getDecoder().decode(exchanges[1].path("body").asText())
        assertEquals(input.requestBodySha256, sha256Hex(wireBody))
        val submitted = json.readTree(wireBody)
        assertEquals(wallet, submitted.path("target").path("id").asText())
        assertEquals("wallet", submitted.path("target").path("kind").asText())
        assertEquals(request, submitted.path("intent"))
        assertThrows(IllegalArgumentException::class.java) { client(helper, false).quotaWalletStatus(token, input) }

        operation.put("business_id", "unrelated")
        Files.writeString(receiptFile, reply(status.toString(), environment = "sandbox"))
        assertEquals("mismatched_quota_operation",
            assertThrows(SeallarException::class.java) { client.quotaWalletStatus(token, input) }.code)
    }

    @Test
    fun `sandbox signing never falls back to production or uses DPoP`() {
        val helper = executable("/bin/cat > \"\$0.log\"\nexec /bin/cat \"\$0.reply\"")
        Files.writeString(helper.resolveSibling("helper.reply"), reply("{}"))
        val mismatch = assertThrows(SeallarException::class.java) { client(helper, true).issueToken("fixture-client", "fixture-secret") }
        assertEquals("environment_mismatch", mismatch.code)
        val logged = Files.readAllLines(helper.resolveSibling("helper.log"))
        assertEquals(1, logged.size)
        assertEquals("sandbox", json.readTree(logged.single()).path("headers").path("X-Seallar-Environment").asText())

        assertThrows(IllegalArgumentException::class.java) {
            SeallarClient.builder().withDpopProofProvider { _, _, _ -> "a.b.c" }.withSandboxMtlsTransport(transport(helper))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SeallarClient.builder().withSandboxMtlsTransport(transport(helper)).withDpopProofProvider { _, _, _ -> "a.b.c" }
        }
    }

    @Test
    fun `wrong TLS evidence and an over-deadline process both fail closed`() {
        val forged = executable("/bin/cat >/dev/null\nexec /bin/cat \"\$0.reply\"")
        Files.writeString(forged.resolveSibling("helper.reply"), reply("{}", tls + ("curve" to "X25519")))
        assertThrows(IOException::class.java) { transport(forged).exchange(request(Duration.ofSeconds(3))) }

        val hanging = executable("exec /bin/sleep 15")
        assertTimeout(Duration.ofSeconds(3)) {
            assertThrows(IOException::class.java) { transport(hanging).exchange(request(Duration.ofMillis(100))) }
        }
    }

    private fun request(timeout: Duration) = TransportRequest(
        "GET", URI("https://api.seallar.com/v1/signing-requests/fixture"), emptyMap(), byteArrayOf(), timeout,
    )

    private fun executable(script: String): Path = Files.writeString(directory.resolve("helper"), "#!/bin/sh\n$script\n").also {
        Files.setPosixFilePermissions(it, PosixFilePermissions.fromString("rwx------"))
    }

    private fun transport(helper: Path) = PqMtlsTransport.create(helper, directory, "1".repeat(64), "2".repeat(64))

    private fun client(helper: Path, sandbox: Boolean): SeallarClient {
        val builder = SeallarClient.builder().withClock(Clock.fixed(Instant.ofEpochSecond(1_799_999_990), ZoneOffset.UTC))
        val pq = transport(helper)
        return (if (sandbox) builder.withSandboxMtlsTransport(pq) else builder.withMtlsTransport(pq)).build()
    }

    private fun reply(body: String, evidence: Map<String, String> = tls, environment: String = "production"): String = json.writeValueAsString(
        mapOf(
            "status" to 200, "headers" to mapOf("X-Seallar-Environment" to listOf(environment),
                "Content-Type" to listOf("application/json")),
            "body" to body.toByteArray(Charsets.UTF_8), "tls" to evidence,
        ),
    )
}
