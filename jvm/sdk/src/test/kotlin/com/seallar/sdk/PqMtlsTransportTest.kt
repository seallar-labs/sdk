package com.seallar.sdk

import com.fasterxml.jackson.databind.ObjectMapper
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTimeout
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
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

    @Test
    fun `subprocess failure after one signing write leaves the original ID readable and verifiable`() {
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
            reply("""{"access_token":"fixture-token","token_type":"Bearer","expires_in":300,"scope":"read sign"}"""),
        )
        Files.writeString(helper.resolveSibling("helper.receipt"), reply(fixture.path("receipt").toString()))
        val client = SeallarClient.builder().withMtlsTransport(transport(helper))
            .withClock(Clock.fixed(Instant.ofEpochSecond(1_799_999_990), ZoneOffset.UTC)).build()
        val token = client.issueToken("fixture-client", "fixture-secret")
        val approved = ApprovedWithdrawal.of(intent, 1_800_000_120, listOf(ApprovalSignature("test-approver", "QQ==")))

        val uncertain = assertThrows(SubmissionUncertainException::class.java) { client.submit(token, approved) }
        assertEquals(intent.requestId, uncertain.requestId)
        val verified = client.verifyCompleted(intent, client.status(token, intent), fixture.path("registered_public_key_der").asText())
        assertEquals(intent.requestId, verified.requestId)

        val exchanges = Files.readAllLines(helper.resolveSibling("helper.log")).map { json.readTree(it) }
        assertEquals(
            listOf("POST /oauth/token", "POST /v1/signing-requests", "GET /v1/signing-requests/${intent.requestId}"),
            exchanges.map { "${it.path("method").asText()} ${it.path("path").asText()}" },
        )
        val submission = json.readTree(Base64.getDecoder().decode(exchanges[1].path("body").asText()))
        assertEquals(intent.originalBase64, submission.path("intent").path("original").asText())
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

    private fun reply(body: String, evidence: Map<String, String> = tls): String = json.writeValueAsString(
        mapOf(
            "status" to 200, "headers" to mapOf("X-Seallar-Environment" to listOf("production"),
                "Content-Type" to listOf("application/json")),
            "body" to body.toByteArray(Charsets.UTF_8), "tls" to evidence,
        ),
    )
}
