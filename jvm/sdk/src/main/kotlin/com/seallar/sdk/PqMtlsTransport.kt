package com.seallar.sdk

import com.fasterxml.jackson.core.JsonFactory
import com.fasterxml.jackson.core.StreamReadConstraints
import com.fasterxml.jackson.core.StreamReadFeature
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Connects through the Seallar Go helper using an enrolled PQ mTLS client identity. */
class PqMtlsTransport private constructor(
    private val command: List<String>,
) : Transport {
    companion object {
        private const val HOST = "api.seallar.com"
        // Allow room for Base64 and escaping the helper's bounded 64 KiB HTTP headers.
        private const val BRIDGE_REPLY_LIMIT = (RESPONSE_LIMIT + 2) / 3 * 4 + 400 * 1024
        private val sha256 = Regex("[0-9a-f]{64}")
        private val walletStatusPath = Regex("/v1/signing-requests/[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
        private val tlsEvidence = mapOf(
            "version" to "TLS 1.3",
            "curve" to "X25519MLKEM768",
            "alpn" to "http/1.1",
            "server_key" to "ML-DSA-65",
            "client_key" to "ML-DSA-65",
            "verified_name" to HOST,
        )
        private val mapper = ObjectMapper(
            JsonFactory.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .streamReadConstraints(
                    StreamReadConstraints.builder().maxNestingDepth(8).maxStringLength(BRIDGE_REPLY_LIMIT).build(),
                )
                .build(),
        ).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)

        /**
         * Use a trusted, locally built helper and the registered certificate files in an owner-private directory.
         * Both pins are independently enrolled, lowercase SHA-256 digests of the leaf certificates' DER bytes.
         */
        @JvmStatic
        fun create(
            helper: Path,
            enrollmentDirectory: Path,
            serverLeafDerSha256: String,
            clientLeafDerSha256: String,
        ): PqMtlsTransport {
            val pins = listOf(serverLeafDerSha256, clientLeafDerSha256)
            require(serverLeafDerSha256 != clientLeafDerSha256 && pins.all { pin ->
                sha256.matches(pin) && pin.any { it != '0' }
            }) {
                "Expected distinct, nonzero, lowercase SHA-256 pins for both enrolled leaves"
            }
            val executable = helper.toAbsolutePath().normalize()
            val enrollment = enrollmentDirectory.toAbsolutePath().normalize()
            require(Files.isRegularFile(executable) && Files.isExecutable(executable)) {
                "Expected an executable Seallar PQ mTLS helper"
            }
            require(Files.isDirectory(enrollment)) { "Expected a private PQ mTLS enrollment directory" }
            return PqMtlsTransport(listOf(executable.toString(), enrollment.toString(), serverLeafDerSha256, clientLeafDerSha256))
        }
    }

    @Throws(IOException::class, InterruptedException::class)
    override fun exchange(request: TransportRequest): TransportResponse {
        val uri = request.uri
        val walletStatus = request.method == "GET" && request.headers["X-Seallar-Environment"] == "sandbox" &&
            uri.rawQuery == "target=wallet" && walletStatusPath.matches(uri.rawPath)
        require(uri.scheme == "https" && uri.rawAuthority == HOST && (uri.rawQuery == null || walletStatus) &&
            uri.rawFragment == null) {
            "PQ mTLS transport requires the canonical Seallar API target"
        }
        val deadline = System.nanoTime() + request.timeout.toNanos()
        val path = if (walletStatus) uri.rawPath + "?target=wallet" else uri.rawPath
        val payload = mapper.writeValueAsBytes(
            mapOf("method" to request.method, "path" to path, "headers" to request.headers, "body" to request.body),
        )
        val process = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).apply {
            // Keep only the Windows loader settings. Credentials are sent through the process pipe.
            environment().keys.removeIf { !it.equals("SYSTEMROOT", true) && !it.equals("WINDIR", true) }
        }.start()
        // The helper reads one request to EOF before emitting its response. The deadline covers both pipes.
        val transfer = FutureTask {
            process.outputStream.use { it.write(payload) }
            val reply = process.inputStream.use { it.readNBytes(BRIDGE_REPLY_LIMIT + 1) }
            if (reply.size > BRIDGE_REPLY_LIMIT || process.waitFor() != 0) {
                throw IOException("Invalid or incomplete PQ mTLS exchange")
            }
            reply
        }
        val reply = try {
            Thread(transfer, "seallar-pq-mtls").apply {
                isDaemon = true
                start()
            }
            transfer.get(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)
        } catch (_: TimeoutException) {
            throw IOException("PQ mTLS exchange deadline exceeded")
        } catch (_: ExecutionException) {
            throw IOException("Invalid or incomplete PQ mTLS exchange")
        } finally {
            transfer.cancel(true)
            if (process.isAlive) process.destroyForcibly()
        }
        return decode(reply, request)
    }

    private fun decode(reply: ByteArray, request: TransportRequest): TransportResponse {
        val document = mapper.readTree(reply) ?: throw IOException("Missing PQ mTLS response")
        val status = document.path("status")
        val transport = document.path("tls")
        if (!status.isInt || status.intValue() !in 200..599 || status.intValue() in 300..399 ||
            !tlsEvidence.all { (name, value) -> transport.path(name).textValue() == value }
        ) {
            throw IOException("Unexpected HTTP status or PQ mTLS evidence")
        }
        val headers = document.path("headers")
        if (!headers.isObject) throw IOException("Invalid PQ mTLS response headers")
        val headerMap = headers.properties().associate { (name, values) ->
            if (!values.isArray || values.any { !it.isTextual }) throw IOException("Invalid PQ mTLS response header")
            name to values.map(JsonNode::textValue)
        }
        val body = document.path("body").textValue() ?: throw IOException("Missing PQ mTLS response body")
        val bytes = try {
            Base64.getDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            throw IOException("Invalid PQ mTLS response body")
        }
        if (bytes.size > RESPONSE_LIMIT) throw IOException("API response exceeded the size limit")
        return TransportResponse(status.intValue(), request.uri, headerMap, bytes)
    }
}
