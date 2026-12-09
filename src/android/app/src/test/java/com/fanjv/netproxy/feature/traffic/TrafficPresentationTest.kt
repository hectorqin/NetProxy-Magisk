package com.fanjv.netproxy.feature.traffic

import com.fanjv.netproxy.feature.apps.presentation.AppInfoModel
import com.fanjv.netproxy.feature.traffic.data.CaptureRecord
import com.fanjv.netproxy.feature.traffic.data.CaptureSourceApp
import com.fanjv.netproxy.feature.traffic.data.CaptureExit
import com.fanjv.netproxy.feature.traffic.data.CaptureHop
import com.fanjv.netproxy.feature.traffic.data.CapturedBody
import com.fanjv.netproxy.feature.traffic.data.CapturedHttp
import com.fanjv.netproxy.feature.traffic.data.CapturedMessage
import com.fanjv.netproxy.feature.traffic.data.SseDetail
import com.fanjv.netproxy.feature.traffic.data.SseEvent
import com.fanjv.netproxy.feature.traffic.presentation.SessionGrouping
import com.fanjv.netproxy.feature.traffic.presentation.asCurl
import com.fanjv.netproxy.feature.traffic.presentation.bodyChunks
import com.fanjv.netproxy.feature.traffic.presentation.captureAppGroups
import com.fanjv.netproxy.feature.traffic.presentation.captureHex
import com.fanjv.netproxy.feature.traffic.presentation.captureMediaName
import com.fanjv.netproxy.feature.traffic.presentation.displayBody
import com.fanjv.netproxy.feature.traffic.presentation.groupSessions
import com.fanjv.netproxy.feature.traffic.presentation.matchesSession
import com.fanjv.netproxy.feature.traffic.data.CaptureDetail
import com.fanjv.netproxy.feature.traffic.data.mergedWith
import com.fanjv.netproxy.feature.traffic.data.normalizeCaptureSearchQuery
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrafficPresentationTest {
    @Test fun capturePickerGroupsProfilesAndKeepsSelectedAppsVisible() {
        val app = AppInfoModel("example.app", "Example")
        val clone = app.copy(userId = "11")
        val system = AppInfoModel("system.app", "System", isSystem = true)
        val catalog = listOf(app, clone, system).associateBy { it.id }
        val hidden = captureAppGroups(catalog, emptySet(), showSystem = false)
        assertEquals(mapOf("0" to listOf(app), "11" to listOf(clone)), hidden)
        assertEquals(listOf(app, system), captureAppGroups(catalog, emptySet(), showSystem = true)["0"])
        val selected = captureAppGroups(catalog, setOf(system.id, "11:missing.app"), showSystem = false)
        assertEquals(listOf(app, system), selected["0"])
        assertEquals(listOf("11:example.app", "11:missing.app"), selected["11"]?.map { it.id })
    }
    @Test fun groupsByAndroidProfileHostAndActualOutboundChain() {
        val first = CaptureRecord("now", "GET", "EXAMPLE.test.:443", "Proxy", 200, durationMs = 1,
            sourceApp = CaptureSourceApp(10123, 0, "com.example.app"),
            exit = CaptureExit(chain = listOf(CaptureHop("Proxy", "selector"), CaptureHop("node-x", "vless"))))
        val second = first.copy(host = "example.test", sourceApp = CaptureSourceApp(1110123, 11, "com.example.app"),
            exit = CaptureExit(chain = listOf(CaptureHop("node-y", "vless"))))
        val third = first.copy(host = "[2001:db8::1]:443", outbound = "direct", sourceApp = null, exit = null)
        val fourth = third.copy(outbound = "block")
        val records = listOf(first, second, third, fourth)
        assertEquals(mapOf(null to records), records.groupSessions(SessionGrouping.None))
        assertEquals(mapOf("0:com.example.app" to listOf(first), "11:com.example.app" to listOf(second),
            null to listOf(third, fourth)), records.groupSessions(SessionGrouping.App))
        assertEquals(mapOf("example.test" to listOf(first, second), "2001:db8::1" to listOf(third, fourth)),
            records.groupSessions(SessionGrouping.Domain))
        assertEquals(listOf("Proxy → node-x", "Proxy → node-y", "direct", "block"),
            records.groupSessions(SessionGrouping.Outbound).keys.toList())
    }

    @Test fun filtersByActualRewriteAppAndSelectedNode() {
        val record = CaptureRecord("now", "GET", "example.test", "Proxy", 200, durationMs = 1,
            rewritten = true, exit = CaptureExit(chain = listOf(CaptureHop("Auto", "urltest"),
                CaptureHop("node-x", "direct")), packageName = "com.example.app"))
        assertTrue(record.matchesSession("", null, null, null, true, "com.example.app", "node-x"))
        assertFalse(record.copy(rewritten = false).matchesSession("", null, null, null, rewrittenOnly = true))
        assertFalse(record.matchesSession("", null, null, null, outbound = "node-y"))
        assertFalse(record.matchesSession("", null, null, null, app = "com.example.other"))
    }

    @Test fun bodyChunksPreserveLineBreaksAndUnicode() {
        val data = "prefix\n" + "x".repeat(2047) + "🚀\nend"
        val chunks = bodyChunks(data)
        assertEquals(data, chunks.joinToString(""))
        assertTrue(chunks.all { it.length <= 2048 && !it.last().isHighSurrogate() })
    }

    @Test fun appFilterDistinguishesAndroidUsers() {
        val record = CaptureRecord("now", "GET", "example.test", "Proxy", 200, durationMs = 1,
            sourceApp = CaptureSourceApp(1010123, 10, "com.example.app"))
        assertTrue(record.matchesSession("", null, null, null, app = "10:com.example.app"))
        assertFalse(record.matchesSession("", null, null, null, app = "0:com.example.app"))
    }

    @Test fun sessionSearchMatchesPathAndCombinesFilters() {
        val record = CaptureRecord("2026-01-01T00:00:00Z", "POST", "example.test", "direct", 201,
            tls = "decrypted", durationMs = 2, target = "/orders?q=new")
        assertTrue(record.matchesSession("HTTPS://example.test/orders", "POST", 2, "decrypted"))
        assertFalse(record.matchesSession("/orders", "GET", 2, "decrypted"))
        assertFalse(record.matchesSession("/orders", "POST", 2, "tunnel"))
        assertFalse(record.matchesSession("/orders", "POST", 4, "decrypted"))
    }

    @Test fun bodyFormattingUsesJsonContentTypeAndKeepsInvalidData() {
        assertEquals("{\n    \"ok\": true\n}", displayBody("{\"ok\":true}", "application/problem+json; charset=utf-8"))
        assertEquals("{invalid", displayBody("{invalid", "application/json"))
        assertEquals("{\"ok\":true}", displayBody("{\"ok\":true}", "text/plain"))
    }

    @Test fun captureMediaPresentationDoesNotRenderMarkupOrTrustRemotePaths() {
        assertEquals("file name.png", captureMediaName("../../file name.png", "png"))
        assertEquals("capture.mp4", captureMediaName("..", "mp4"))
        assertEquals("00 7f ff", captureHex("AH//"))
        assertEquals("order = test file\nempty = ", displayBody("order=test+file&empty=", "application/x-www-form-urlencoded"))
        assertEquals("<svg>\n<path/>\n</svg>", displayBody("<svg><path/></svg>", "image/svg+xml"))
    }

    @Test fun curlQuotesArgumentsAndStreamsEncodedBodyWithoutContentLength() {
        val body = CapturedBody("AQI=", "base64", "application/octet-stream", truncated = true)
        val message = CapturedMessage(mapOf("X-Test" to listOf("don't"), "Content-Length" to listOf("42")), false, body)
        val detail = CapturedHttp("https://example.test/a?b=c&d=e", false, message, message)
        val command = asCurl("POST", detail)
        assertTrue(command.startsWith("# Capture incomplete"))
        assertTrue(command.contains("printf %s 'AQI=' | base64 -d | curl"))
        assertTrue(command.contains("--header 'X-Test: don'\"'\"'t'"))
        assertTrue(command.contains("--data-binary @- -- 'https://example.test/a?b=c&d=e'"))
        assertFalse(command.contains("Content-Length"))
    }

    @Test fun curlTreatsAtPrefixedBodyAndGlobsAsLiteralData() {
        val body = CapturedBody("@not-a-file", "text", "text/plain", truncated = false)
        val message = CapturedMessage(mapOf("X-Empty" to listOf("")), false, body)
        val command = asCurl("POST", CapturedHttp("https://example.test/[item]", false, message, message))
        assertTrue(command.contains("curl -q --globoff"))
        assertTrue(command.contains("--header 'X-Empty;'"))
        assertTrue(command.contains("--data-raw '@not-a-file'"))
    }

    @Test fun serverMatchedQueryKeepsDeepBodyAndHeaderHitsVisible() {
        val deepHit = CaptureRecord("2026-01-01T00:00:00Z", "POST", "api.example.test", "Proxy", 200,
            durationMs = 5, target = "/v1/sync", matchHint = "response.body", streaming = true)
        assertFalse(deepHit.matchesSession("secret_token", null, null, null))
        assertTrue(deepHit.matchesSession("secret_token", "POST", 2, null, serverMatchedQuery = "secret_token"))
        // 退格删字与前向追加字符的防抖期间，已匹配旧查询词的深层命中记录保持可见，无关词立即隐藏。
        assertTrue(deepHit.matchesSession("secret_tok", "POST", 2, null, serverMatchedQuery = "secret_token"))
        assertTrue(deepHit.matchesSession("secret_token_extra", "POST", 2, null, serverMatchedQuery = "secret_token"))
        assertFalse(deepHit.matchesSession("unrelated_keyword", "POST", 2, null, serverMatchedQuery = "secret_token"))
    }

    @Test fun searchQueryNormalizationRespectsUtf8ByteLimitAndSurrogates() {
        val cjk = "测".repeat(200) // 600 UTF-8 字节
        val normalized = normalizeCaptureSearchQuery("  $cjk  ")
        assertTrue(normalized.encodeToByteArray().size <= 512)
        assertEquals(170, normalized.length)

        val emoji = "a".repeat(510) + "🚀" // 510 + 4 = 514 字节，不应截出半个代理对
        val trimmedEmoji = normalizeCaptureSearchQuery(emoji)
        assertEquals(510, trimmedEmoji.encodeToByteArray().size)
        assertFalse(trimmedEmoji.last().isHighSurrogate())
    }

    @Test fun recordMergedWithDetailUpdatesPostStreamAuditFields() {
        val initial = CaptureRecord("2026-01-01T00:00:00Z", "POST", "grpc.example.test", "Proxy", 0,
            durationMs = 12, streaming = true)
        val detail = CaptureDetail(
            streaming = false, status = 200, durationMs = 450,
            rewrite = "response", rewritten = true, protocol = "h2",
        )
        val merged = initial.mergedWith(detail)
        assertFalse(merged.streaming)
        assertEquals(200, merged.status)
        assertEquals(450L, merged.durationMs)
        assertTrue(merged.rewritten)
        assertEquals("response", merged.rewrite)
        assertEquals("h2", merged.protocol)
    }

    @Test fun curlAddsHttp2NoBufferAndStreamingIncompleteHeader() {
        val body = CapturedBody("", "text", "text/plain", truncated = false)
        val message = CapturedMessage(emptyMap(), false, body)
        val sse = SseDetail(events = listOf(SseEvent(index = 1, event = "delta", data = "hi", size = 2, offsetMs = 10)))
        val detail = CapturedHttp("https://example.test/v1/events", false, message, message, sse = sse)
        val command = asCurl("GET", detail, protocol = "h2", streaming = true)
        assertTrue(command.startsWith("# Capture incomplete"))
        assertTrue(command.contains("--http2"))
        assertTrue(command.contains("--no-buffer"))
    }
}
