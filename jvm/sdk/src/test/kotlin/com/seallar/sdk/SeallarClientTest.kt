package com.seallar.sdk

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.node.ObjectNode
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.net.URI
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

class SeallarClientTest {
    private val json = ObjectMapper()
    private val fixture: JsonNode = json.readTree(javaClass.getResourceAsStream("/withdrawal-example.json"))
    private val intent = WithdrawalIntent.of(
        fixture.path("request_id").asText(), fixture.path("key_id").asText(), fixture.path("original").asText(),
    )
    private val pin = fixture.path("registered_public_key_der").asText()
    private val fixed = Clock.fixed(Instant.ofEpochSecond(1_799_999_990), ZoneOffset.UTC)
    private val receipt get() = fixture.path("receipt").deepCopy<ObjectNode>()
    private val tokens = """{"access_token":"local-test-token","token_type":"DPoP","expires_in":300,"scope":"read sign"}"""

    @Test
    fun `only canonical host carries token exchange challenge signed request and readback`() {
        val operations = mutableListOf<String>()
        val proofs = mutableListOf<Triple<String, URI, String?>>()
        val client = SeallarClient.builder()
            .withDpopProofProvider { method, uri, token ->
                proofs.add(Triple(method, uri, token))
                "a.b.c"
            }
            .withDpopTransport { request ->
                operations.add("${request.method} ${request.uri.rawPath}")
                assertEquals("https://api.seallar.com", request.uri.scheme + "://" + request.uri.rawAuthority)
                assertEquals("production", request.headers["X-Seallar-Environment"])
                assertEquals("a.b.c", request.headers["DPoP"])
                when (request.uri.path) {
                    "/oauth/token" -> {
                        assertEquals("Basic Y2xpZW50OnNlY3JldA==", request.headers["Authorization"])
                        assertEquals("application/x-www-form-urlencoded", request.headers["Content-Type"])
                        assertEquals("grant_type=client_credentials&scope=read+sign", String(request.body, UTF_8))
                        response(request, tokens)
                    }
                    "/v1/signing-keys/${intent.keyId}" -> {
                        assertEquals("DPoP local-test-token", request.headers["Authorization"])
                        response(request, """{"data":{"key_id":"${intent.keyId}","algorithm":"NONE_WITH_ECDSA","signature_format":"DER","public_key_der":"$pin","approval_required":true,"max_intent_bytes":8192}}""")
                    }
                    "/v1/approval-challenges" -> {
                        val body = json.readTree(request.body)
                        assertEquals(intent.requestId, body.path("request_id").asText())
                        assertEquals(intent.originalBase64, body.path("intent").asText())
                        response(request, """{"data":{"protocol":"seallar-sandbox/application-approval/v1","expires_at":1800000120,"digest_b64":"9SehpBes5dtc1M4gwkKVipy8OTE0Qtncv97q0EeYHIE="}}""")
                    }
                    "/v1/signing-requests" -> {
                        val body = json.readTree(request.body)
                        assertEquals(intent.keyId, body.path("target").path("id").asText())
                        assertEquals(intent.requestId, body.path("intent").path("request_id").asText())
                        assertEquals(intent.originalBase64, body.path("intent").path("original").asText())
                        assertEquals(1800000120L, body.path("intent").path("approval").path("expires_at").asLong())
                        assertEquals("approval-1", body.path("intent").path("approval").path("signatures")[0].path("approver_id").asText())
                        response(request, """{"data":{"request_id":"${intent.requestId}","key_id":"${intent.keyId}","status":"SUBMITTED"}}""", 202)
                    }
                    "/v1/signing-requests/${intent.requestId}" -> response(request, receipt.toString())
                    else -> error("Unrecognized request path")
                }
            }.withClock(fixed).build()

        val token = client.issueToken("client", "secret")
        assertEquals(pin, client.readKey(token, intent.keyId).publicKeyDerBase64)
        val challenge = client.requestApproval(token, intent)
        val approved = ApprovedWithdrawal.of(intent, challenge.expiresAtEpochSeconds, listOf(ApprovalSignature("approval-1", "QQ==")))
        assertEquals(SigningStatus.SUBMITTED, client.submit(token, approved).status)
        val verified = client.verifyCompleted(intent, client.status(token, intent), pin)
        assertEquals("0xfd0f677d31185afbcf2bfd2d9c0219af4179553d", verified.sender)
        assertEquals("0x11ab692c08439106061675b7db183c9aa33245c6b0c25d347001fa97edb0cb5b", verified.transactionHash)
        assertEquals("0", verified.nonce.toString())
        assertEquals(intent.requestId, verified.requestId)
        assertEquals(
            listOf(
                "POST /oauth/token", "GET /v1/signing-keys/${intent.keyId}", "POST /v1/approval-challenges",
                "POST /v1/signing-requests", "GET /v1/signing-requests/${intent.requestId}",
            ), operations,
        )
        assertEquals(null, proofs.first().third)
        assertTrue(proofs.drop(1).all { it.third == "local-test-token" })
    }

    @Test
    fun `lost signing response is reconciled by reading the same id without a new write`() {
        for (failure in listOf(0, 409, 503, 200)) {
            val operations = mutableListOf<String>()
            val client = client { request ->
                operations.add("${request.method} ${request.uri.path}")
                when {
                    request.uri.path == "/oauth/token" -> response(request, tokens)
                    request.method == "GET" -> response(request, receipt.toString())
                    failure == 0 -> throw IOException("Simulated lost response")
                    failure == 409 -> response(request, """{"code":"execution_unknown"}""", 409)
                    failure == 503 -> response(request, """{"code":"backend"}""", 503)
                    else -> response(request, """{"data":{"request_id":"different","key_id":"${intent.keyId}","status":"COMPLETED"}}""")
                }
            }
            val token = client.issueToken("client", "secret")
            val error = assertThrows(SubmissionUncertainException::class.java) { client.submit(token, approved()) }
            assertEquals(intent.requestId, error.requestId)
            assertEquals(SigningStatus.COMPLETED, client.status(token, intent).status)
            assertEquals(
                listOf("POST /oauth/token", "POST /v1/signing-requests", "GET /v1/signing-requests/${intent.requestId}"),
                operations,
            )
        }
    }

    @Test
    fun `reserved unknown and missing status cannot trigger another submission`() {
        var statusResponse = responseForState("UNKNOWN")
        var calls = 0
        val client = client { request ->
            calls++
            when (request.method) {
                "GET" -> if (statusResponse == "404") response(request, """{"code":"signing_request_not_found"}""", 404)
                    else response(request, statusResponse)
                else -> response(request, tokens)
            }
        }
        val token = client.issueToken("client", "secret")
        assertEquals(SigningStatus.UNKNOWN, client.status(token, intent).status)
        statusResponse = responseForState("RESERVED")
        assertEquals(SigningStatus.RESERVED, client.status(token, intent).status)
        statusResponse = "404"
        val error = assertThrows(SeallarException::class.java) { client.status(token, intent) }
        assertEquals(404, error.statusCode)
        assertEquals("signing_request_not_found", error.code)
        assertEquals(4, calls)
    }

    @Test
    fun `environment host and JSON checks fail closed without leaking credentials`() {
        for (variant in listOf("missing", "sandbox", "duplicate", "redirect", "duplicate-json", "trailing-json")) {
            val client = client { request ->
                val values = when (variant) {
                    "missing" -> emptyList()
                    "sandbox" -> listOf("sandbox")
                    "duplicate" -> listOf("production", "production")
                    else -> listOf("production")
                }
                val body = when (variant) {
                    "duplicate-json" -> tokens.replace(""" "scope" """.trim(), """"scope":"read","scope"""")
                    "trailing-json" -> tokens + "{}"
                    else -> tokens
                }
                response(
                    request, body, env = values,
                    effectiveUri = if (variant == "redirect") URI("https://seallar.com/v1/oauth/token") else request.uri,
                )
            }
            val error = assertThrows(SeallarException::class.java) { client.issueToken("client", "secret") }
            assertFalse(error.message!!.contains("secret"))
            assertFalse(error.message!!.contains("local-test-token"))
        }
    }

    @Test
    fun `completed receipt rejects wrong pin changed transaction nonce signature and hash`() {
        val operations = listOf<(ObjectNode) -> Unit>(
            { result -> result.put("signature", "QQ==") },
            { result -> (result.path("evm") as ObjectNode).put("transaction_hash", "0x" + "0".repeat(64)) },
            { result -> (result.path("evm").path("intent") as ObjectNode).put("nonce", "1") },
            { result -> (result.path("evm") as ObjectNode).put("signed_transaction", intent.originalBase64) },
            { result -> result.put("public_key_der", "QQ==") },
        )
        for (change in operations) {
            val modified = receipt
            change(modified.path("data") as ObjectNode)
            val client = client { request ->
                response(request, if (request.method == "GET") modified.toString() else tokens)
            }
            val result = client.status(client.issueToken("client", "secret"), intent)
            assertThrows(SeallarException::class.java) { client.verifyCompleted(intent, result, pin) }
        }
        val client = client { request -> response(request, if (request.method == "GET") receipt.toString() else tokens) }
        val result = client.status(client.issueToken("client", "secret"), intent)
        assertThrows(SeallarException::class.java) { client.verifyCompleted(intent, result, "QQ==") }
    }

    @Test
    fun `untrusted ids expired approval and duplicate approvers cannot send signing post`() {
        assertThrows(IllegalArgumentException::class.java) {
            WithdrawalIntent.of("../signing-requests", intent.keyId, intent.originalBase64)
        }
        assertThrows(IllegalArgumentException::class.java) {
            WithdrawalIntent.of(intent.requestId, intent.keyId, intent.originalBase64 + " ")
        }
        val approval = ApprovalSignature("approval-1", "QQ==")
        assertThrows(IllegalArgumentException::class.java) {
            ApprovedWithdrawal.of(intent, 1_800_000_120, listOf(approval, approval))
        }
        val client = client { request ->
            assertEquals("/oauth/token", request.uri.path)
            response(request, tokens)
        }
        val token = client.issueToken("client", "secret")
        assertThrows(IllegalArgumentException::class.java) {
            client.submit(token, ApprovedWithdrawal.of(intent, 1_799_999_989, listOf(approval)))
        }
    }

    private fun approved() = ApprovedWithdrawal.of(intent, 1_800_000_120, listOf(ApprovalSignature("approval-1", "QQ==")))

    private fun client(transport: Transport) = SeallarClient.builder()
        .withDpopProofProvider { _, _, _ -> "a.b.c" }.withDpopTransport(transport).withClock(fixed).build()

    private fun responseForState(state: String): String =
        """{"data":{"request_id":"${intent.requestId}","key_id":"${intent.keyId}","status":"$state"}}"""

    private fun response(
        request: TransportRequest,
        body: String,
        code: Int = 200,
        env: List<String> = listOf("production"),
        effectiveUri: URI = request.uri,
    ): TransportResponse = TransportResponse(
        code, effectiveUri, mapOf("x-seallar-environment" to env, "content-type" to listOf("application/json")),
        body.toByteArray(UTF_8),
    )
}
