// SPDX-License-Identifier: AGPL-3.0-or-later

@file:OptIn(ExperimentalTime::class)

package one.wabbit.web.blacklistde

import io.ktor.client.HttpClient
import io.ktor.client.plugins.expectSuccess
import io.ktor.client.plugins.pluginOrNull
import io.ktor.client.request.accept
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headers
import io.ktor.http.isSuccess
import kotlin.concurrent.Volatile
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.ExperimentalTime
import kotlin.time.Instant
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.IOException
import one.wabbit.web.common.Etiquette
import one.wabbit.web.common.RetryAction
import one.wabbit.web.common.RetryPolicy
import one.wabbit.web.common.Schedule
import one.wabbit.web.common.Timeouts
import one.wabbit.web.common.applyEtiquette
import one.wabbit.web.common.applyTimeouts
import one.wabbit.web.common.consumeRawBodyPrefixUtf8
import one.wabbit.web.common.runWithRetry

object BlacklistDeParser {
    sealed class ParseResult {
        data class Success(val ips: List<String>) : ParseResult()

        data class Empty(val rawSample: String) : ParseResult()

        data class Suspicious(val rawSample: String) : ParseResult()
    }

    private val IPV4_LIKE = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    // very permissive: hex, colons, dots (for v4-mapped), '%' for zone ids
    private val IPV6_LIKE = Regex("""^[0-9A-Fa-f:%.]+$""")

    private fun looksLikeIp(s: String) = IPV4_LIKE.matches(s) || IPV6_LIKE.matches(s)

    fun parseIpList(body: String): ParseResult {
        val lines =
            body
                .lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .toList()

        // NOTE: we are being intentionally permissive here.
        val ips = lines.filter { looksLikeIp(it) }

        return when {
            ips.isNotEmpty() -> ParseResult.Success(ips)
            lines.isEmpty() -> ParseResult.Empty(rawSample = "")
            else -> ParseResult.Suspicious(rawSample = lines.take(10).joinToString("\n"))
        }
    }
}

sealed class BlacklistDeError(message: String, cause: Throwable? = null) :
    Exception(message, cause) {
    class EmptyPayload(val url: String) : BlacklistDeError("Empty payload from $url")

    class SuspiciousPayload(val url: String, val sample: String) :
        BlacklistDeError("No valid IPs in payload from $url, sample:\n${sample.take(512)}")

    class Http(val url: String, val status: Int, val bodySample: String?) :
        BlacklistDeError(
            buildString {
                append("HTTP $status from $url")
                if (!bodySample.isNullOrBlank()) {
                    append(", body sample: ")
                    append(bodySample.take(256))
                }
            }
        )

    class Network(val url: String, cause: Throwable) :
        BlacklistDeError(
            "Network failure talking to $url: ${cause::class.simpleName}: ${cause.message}",
            cause,
        )
}

typealias BlacklistDeRetryPolicy = RetryPolicy<BlacklistDeError>

interface BlacklistDeApi {
    data class Config(
        /** URL to fetch the blacklist data from. */
        val dataUrl: String = "https://lists.blocklist.de/lists/all.txt",
        /**
         * Duration to cache fetched data. After this period, a new fetch will be attempted on the
         * next request.
         */
        val cachePeriod: Duration = 72.hours,
        /**
         * Duration to serve stale data after a fetch error. If the cached data is older than
         * `cachePeriod + staleWhileError`, fetch errors will be propagated.
         */
        val staleWhileError: Duration = 24.hours,
        /** User-Agent string to identify requests from this client. */
        val etiquette: Etiquette = Etiquette("one.wabbit.blacklistde/1.0"),
        val timeouts: Timeouts = Timeouts(),
        val onRefresh: ((duration: Duration, success: Boolean, error: BlacklistDeError?) -> Unit)? =
            null,
        val retryPolicy: RetryPolicy<BlacklistDeError>? = defaultBlacklistDeRetryPolicy(),
    ) {
        init {
            require(cachePeriod > Duration.ZERO) { "cachePeriod must be positive" }
            require(staleWhileError >= Duration.ZERO) { "staleWhileError must be non-negative" }
            require(dataUrl.isNotBlank()) { "dataUrl must not be blank" }
        }
    }

    interface Cache {
        fun storeList(list: List<String>): Unit

        fun isBlacklisted(ip: String): Boolean

        fun lastUpdate(): Instant?

        fun markAsNotModified(): Unit

        companion object {
            fun inMemory(clock: Clock = Clock.System): Cache =
                object : Cache {
                    @Volatile private var lastUpdate: Instant? = null
                    @Volatile private var snapshot: Set<String> = emptySet()

                    override fun storeList(list: List<String>) {
                        // copy-on-write to avoid exposing partial updates
                        snapshot = list.toSet()
                        lastUpdate = clock.now()
                    }

                    override fun isBlacklisted(ip: String): Boolean = snapshot.contains(ip)

                    override fun lastUpdate(): Instant? = lastUpdate

                    override fun markAsNotModified() {
                        lastUpdate = clock.now()
                    }
                }
        }
    }

    suspend fun isBlacklisted(ip: String): Boolean

    companion object {
        fun defaultBlacklistDeRetryPolicy(): BlacklistDeRetryPolicy {
            val schedule =
                Schedule.retries(
                    maxRetries = 4,
                    baseDelay = 200.milliseconds,
                    maxDelay = 5.seconds,
                    jitterFactor = 0.2,
                )

            return RetryPolicy(schedule) { error, attempt ->
                when (error) {
                    is BlacklistDeError.Network -> {
                        // Transient I/O / timeout → retry
                        RetryAction.Retry()
                    }
                    is BlacklistDeError.Http -> {
                        when (error.status) {
                            in 500..599 -> RetryAction.Retry()
                            429 ->
                                RetryAction
                                    .Retry() // no header available, just fall back to schedule
                            else -> RetryAction.Stop
                        }
                    }
                    is BlacklistDeError.EmptyPayload,
                    is BlacklistDeError.SuspiciousPayload -> {
                        // Content is garbage; retrying probably won't fix it.
                        RetryAction.Stop
                    }
                }
            }
        }
    }
}

class KtorBlacklistDeApi(
    val httpClient: HttpClient,
    val config: BlacklistDeApi.Config,
    val clock: Clock = Clock.System,
    val cache: BlacklistDeApi.Cache = BlacklistDeApi.Cache.inMemory(clock),
) : BlacklistDeApi {
    init {
        check(
            runCatching { httpClient.pluginOrNull(io.ktor.client.plugins.HttpTimeout) }
                .getOrNull() != null
        ) {
            "HttpTimeout plugin must be installed on the provided HttpClient for per-request timeouts to work."
        }
        check(
            runCatching {
                    httpClient.pluginOrNull(io.ktor.client.plugins.compression.ContentEncoding)
                }
                .getOrNull() != null
        ) {
            "ContentEncoding plugin must be installed on the provided HttpClient to decode responses from ${config.dataUrl}."
        }
    }

    private val refreshMutex = Mutex()
    @Volatile private var etag: String? = null
    @Volatile private var lastModified: String? = null

    private suspend fun fetchDataOnce(): List<String>? {
        val response =
            try {
                httpClient.get(config.dataUrl) {
                    expectSuccess = false
                    applyEtiquette(config.etiquette)
                    headers {
                        etag?.let { append(HttpHeaders.IfNoneMatch, it) }
                        lastModified?.let { append(HttpHeaders.IfModifiedSince, it) }
                    }
                    accept(ContentType.Text.Plain)
                    applyTimeouts(config.timeouts)
                }
            } catch (t: Throwable) {
                if (t is CancellationException) throw t
                throw BlacklistDeError.Network(config.dataUrl, t)
            }

        response.headers[HttpHeaders.ETag]?.let { etag = it }
        response.headers[HttpHeaders.LastModified]?.let { lastModified = it }

        try {
            // existing status handling
            return when {
                response.status == HttpStatusCode.NotModified -> {
                    cache.markAsNotModified()
                    null
                }

                response.status.isSuccess() -> {
                    val body = response.bodyAsText()
                    when (val r = BlacklistDeParser.parseIpList(body)) {
                        is BlacklistDeParser.ParseResult.Success -> r.ips
                        is BlacklistDeParser.ParseResult.Empty ->
                            throw BlacklistDeError.EmptyPayload(config.dataUrl)
                        is BlacklistDeParser.ParseResult.Suspicious ->
                            throw BlacklistDeError.SuspiciousPayload(config.dataUrl, r.rawSample)
                    }
                }

                response.status.value in 300..399 -> {
                    val sample =
                        try {
                            response.consumeRawBodyPrefixUtf8(2048)
                        } catch (e: Throwable) {
                            "<failed to read body prefix: ${e::class.simpleName}: ${e.message}>"
                        }

                    throw BlacklistDeError.Http(config.dataUrl, response.status.value, sample)
                }

                else -> {
                    val sample =
                        try {
                            response.consumeRawBodyPrefixUtf8(2048)
                        } catch (e: Throwable) {
                            "<failed to read body prefix: ${e::class.simpleName}: ${e.message}>"
                        }

                    throw BlacklistDeError.Http(config.dataUrl, response.status.value, sample)
                }
            }
        } catch (e: BlacklistDeError) {
            throw e
        } catch (t: Throwable) {
            if (t is CancellationException) throw t

            // Heuristic: only treat IO / low-level Ktor issues as "Network"
            if (t is IOException) {
                throw BlacklistDeError.Network(config.dataUrl, t)
            }

            // Everything else is probably a bug; let it propagate
            throw t
        }
    }

    private suspend fun fetchData(): List<String>? {
        val started = clock.now()
        val policy = config.retryPolicy

        return try {
            val result =
                if (policy == null) {
                    // legacy single-shot behaviour
                    fetchDataOnce()
                } else {
                    runWithRetry(policy) { fetchDataOnce() }
                }

            config.onRefresh?.invoke(clock.now() - started, true, null)
            result
        } catch (e: BlacklistDeError) {
            config.onRefresh?.invoke(clock.now() - started, false, e)
            throw e
        }
    }

    override suspend fun isBlacklisted(ip: String): Boolean {
        val now = clock.now()
        val lastUpdate = cache.lastUpdate()
        val expired = lastUpdate == null || (now - lastUpdate) >= config.cachePeriod

        if (expired) {
            // Single-flight refresh
            refreshMutex.withLock {
                // re-check under lock (classic double-check)
                val lu = cache.lastUpdate()
                val stillExpired = lu == null || (clock.now() - lu) >= config.cachePeriod
                if (stillExpired) {
                    try {
                        val data = fetchData()
                        if (data != null) {
                            cache.storeList(data)
                        }
                    } catch (t: Throwable) {
                        if (t is CancellationException) throw t
                        // serve stale if allowed; otherwise propagate
                        val lu2 = cache.lastUpdate()
                        val tooStale =
                            lu2 == null ||
                                (clock.now() - lu2) > (config.cachePeriod + config.staleWhileError)
                        if (tooStale) throw t
                        // else swallow and keep serving stale
                    }
                }
            }
        }

        return cache.isBlacklisted(ip)
    }
}
