package com.seallar.sdk

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.time.Duration
import java.util.Collections
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ExecutionException
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/** Produces a fresh proof with the registered signer for the SDK-supplied method and URI. */
fun interface DpopProofProvider {
    fun createProof(method: String, uri: URI, accessToken: String?): String
}

/** Trusted transport adapter. Preserve the target, headers, deadline and one-write behavior. */
fun interface Transport {
    @Throws(IOException::class, InterruptedException::class)
    fun exchange(request: TransportRequest): TransportResponse
}

/** Immutable request passed to the configured transport adapter. */
class TransportRequest internal constructor(
    val method: String,
    val uri: URI,
    headers: Map<String, String>,
    body: ByteArray,
    val timeout: Duration,
) {
    val headers: Map<String, String> = Collections.unmodifiableMap(LinkedHashMap(headers))
    private val bodyBytes: ByteArray = body.copyOf()
    val body: ByteArray get() = bodyBytes.copyOf()
}

/** Status, headers and body obtained from the exact SDK target. */
class TransportResponse(
    val statusCode: Int,
    val uri: URI,
    headers: Map<String, List<String>>,
    body: ByteArray,
) {
    private val normalizedHeaders = headers.entries.groupBy(
        { it.key.lowercase(Locale.ROOT) },
        { it.value },
    ).mapValues { (_, values) -> values.flatten() }
    private val bodyBytes = body.copyOf()
    val body: ByteArray get() = bodyBytes.copyOf()
    fun headerValues(name: String): List<String> = normalizedHeaders[name.lowercase(Locale.ROOT)].orEmpty().toList()
}

internal const val RESPONSE_LIMIT = 192 * 1024

internal class JdkTransport(private val client: HttpClient) : Transport {
    init {
        require(client.followRedirects() == HttpClient.Redirect.NEVER && client.authenticator().isEmpty && client.cookieHandler().isEmpty) {
            "HTTP client must disable redirects, implicit authentication and cookies"
        }
    }

    override fun exchange(request: TransportRequest): TransportResponse {
        val payload = request.body
        val builder = HttpRequest.newBuilder(request.uri).timeout(request.timeout)
        request.headers.forEach { (name, value) -> builder.header(name, value) }
        val publisher = if (payload.isEmpty()) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(payload)
        val inFlight = client.sendAsync(builder.method(request.method, publisher).build()) { LimitedBodySubscriber() }
        val response = try {
            inFlight.get(request.timeout.toMillis(), TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            inFlight.cancel(true)
            throw e
        } catch (_: TimeoutException) {
            inFlight.cancel(true)
            throw IOException("API deadline exceeded")
        } catch (_: ExecutionException) {
            throw IOException("No complete API response")
        }
        return TransportResponse(response.statusCode(), response.uri(), response.headers().map(), response.body())
    }
}

private class LimitedBodySubscriber : HttpResponse.BodySubscriber<ByteArray> {
    private val future = CompletableFuture<ByteArray>()
    private val body = ByteArrayOutputStream()
    private lateinit var subscription: Flow.Subscription

    override fun getBody(): CompletionStage<ByteArray> = future

    override fun onSubscribe(subscription: Flow.Subscription) {
        this.subscription = subscription
        subscription.request(1)
    }

    override fun onNext(item: List<ByteBuffer>) {
        for (buffer in item) {
            if (buffer.remaining() > RESPONSE_LIMIT - body.size()) {
                subscription.cancel()
                future.completeExceptionally(IOException("API response exceeded the size limit"))
                return
            }
            val bytes = ByteArray(buffer.remaining())
            buffer.get(bytes)
            body.write(bytes)
        }
        subscription.request(1)
    }

    override fun onError(error: Throwable) {
        future.completeExceptionally(error)
    }

    override fun onComplete() {
        future.complete(body.toByteArray())
    }
}
