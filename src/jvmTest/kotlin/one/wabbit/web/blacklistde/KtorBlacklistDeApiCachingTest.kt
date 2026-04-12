// SPDX-License-Identifier: LicenseRef-Wabbit-Public-Test-License-1.1

// package one.wabbit.web.blacklistde
//
// import io.ktor.client.request.HttpRequestData
// import io.ktor.client.statement.HttpResponseData
// import io.ktor.client.engine.mock.MockRequestHandleScope
// import io.ktor.client.engine.mock.respond
// import io.ktor.http.*
// import kotlin.test.Test
// import kotlin.test.assertEquals
// import kotlin.test.assertFalse
// import kotlin.test.assertTrue
// import kotlin.time.Duration.Companion.seconds
// import kotlin.time.Instant
//
// class KtorBlacklistDeApiCachingTest {
//
//    @Test
//    fun `uses cached data until cachePeriod expires`() = kotlinx.coroutines.test.runTest {
//        val clock = TestClock(Instant.fromEpochMilliseconds(0))
//
//        var calls = 0
//        val client = mockClient { _: MockRequestHandleScope.(HttpRequestData) ->
//            calls++
//            respond(
//                content = "1.2.3.4\n5.6.7.8\n",
//                status = HttpStatusCode.OK,
//                headers = headersOf(
//                    HttpHeaders.ContentType, ContentType.Text.Plain.toString()
//                )
//            )
//        }
//
//        val api = KtorBlacklistDeApi(
//            httpClient = client,
//            config = BlacklistDeApi.Config(
//                cachePeriod = 10.seconds,
//                staleWhileError = 0.seconds,
//            ),
//            clock = clock,
//        )
//
//        // first call: triggers HTTP, populates cache
//        assertTrue(api.isBlacklisted("1.2.3.4"))
//        assertFalse(api.isBlacklisted("8.8.8.8"))
//        assertEquals(1, calls)
//
//        // still within cachePeriod -> no new HTTP call
//        clock.advance(9.seconds)
//        assertTrue(api.isBlacklisted("5.6.7.8"))
//        assertEquals(1, calls)
//
//        // after cachePeriod -> should refetch
//        clock.advance(2.seconds)
//        assertFalse(api.isBlacklisted("9.9.9.9"))
//        assertEquals(2, calls)
//    }
// }
