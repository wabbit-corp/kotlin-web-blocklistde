// SPDX-License-Identifier: LicenseRef-Wabbit-Public-Test-License-1.1

@file:OptIn(ExperimentalTime::class)

package one.wabbit.web.blacklistde

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.compression.ContentEncoding
import kotlin.test.Ignore
import kotlin.test.Test
import kotlin.time.ExperimentalTime
import kotlinx.coroutines.runBlocking

class BlackListDeTest {
    @Ignore
    @Test
    fun test() {
        runBlocking {
            val httpClient =
                HttpClient(CIO) {
                    install(HttpTimeout)
                    install(ContentEncoding) {
                        deflate(1.0F)
                        gzip(0.9F)
                    }
                }
            val api = KtorBlacklistDeApi(httpClient, config = BlacklistDeApi.Config())
            println(api.isBlacklisted("1.234.83.55"))
        }
    }
}
