package com.doanduy.duytai.core

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URL
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max
import kotlin.math.min

/**
 * Kotlin port of the Duytai v7.7 Download Engine:
 * - Parallel segments (up to 64/128) with bounded IO dispatcher
 * - Dynamic Work-Stealing (split largest active segment when slots free)
 * - Google Tail-at-Scale Hedged Racing on stalled/tail segments
 * - AIMD HTTP 429/503 congestion control + Multi-IP EWMA edge scoring
 * - Preallocated seekable FileChannel in-place writes + SHA-256 verification + MediaStore export
 */
@OptIn(ExperimentalCoroutinesApi::class)
class DuytaiEngine(
    private val stagingRoot: File,
    private val context: Context? = null,
    workerThreads: Int = 128,
    private val allowLocalhostForTests: Boolean = false
) {
    private val ioDispatcher = Dispatchers.IO.limitedParallelism(workerThreads.coerceIn(4, 128))
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val jobSlots = Semaphore(3)
    private val jobs = ConcurrentHashMap<String, ManagedJob>()

    private val _jobList = MutableStateFlow<List<DownloadJobState>>(emptyList())
    val jobList: StateFlow<List<DownloadJobState>> = _jobList.asStateFlow()

    val activeDownloadCount: Int
        get() = jobs.values.count { it.status == JobStatus.DOWNLOADING || it.status == JobStatus.PROBING }

    val aggregateSpeedBps: Long
        get() = jobs.values.filter { it.status == JobStatus.DOWNLOADING }.sumOf { it.speedBps }

    private class ManagedJob(
        val id: String,
        val rawUrl: String,
        val maxConnections: Int,
        val customFileName: String? = null,
        @Volatile var customHeaders: Map<String, String> = emptyMap(),
        val autoMax: Boolean = false
    ) {
        val initialOriginUrl: String = rawUrl
        val initialHeaders: Map<String, String> = customHeaders.toMap()
        @Volatile var resolvedUrl: String = rawUrl
        @Volatile var fileName: String = FormatCatalog.sanitizeFileName(customFileName ?: guessName(rawUrl))
        @Volatile var category: String = FormatCatalog.categorize(fileName, rawUrl)
        @Volatile var status: JobStatus = JobStatus.QUEUED
        @Volatile var totalBytes: Long = 0L
        @Volatile var acceptRanges: Boolean = false
        @Volatile var effectiveMaxConnections: Int = maxConnections.coerceIn(1, 128)
        @Volatile var speedBps: Long = 0L
        @Volatile var peakSpeedBps: Long = 0L
        @Volatile var sha256: String = ""
        @Volatile var publicPath: String = ""
        @Volatile var publicUri: String = ""
        @Volatile var error: String? = null
        @Volatile var rateLimitUntil: Long = 0L
        @Volatile var etag: String = ""
        @Volatile var lastModified: String = ""

        val counters = JobRuntimeCounters()
        val segments = mutableListOf<SegmentState>()
        val edgeLatencyEwma = ConcurrentHashMap<String, Double>()
        val activeConnections = ConcurrentHashMap.newKeySet<HttpURLConnection>()
        val segmentConnections = ConcurrentHashMap<Int, HttpURLConnection>()
        val pausedOrStopped = AtomicBoolean(false)
        @Volatile var lastSyncAtMs: Long = 0L
        var cdnIps: List<String> = emptyList()
        var stagingFile: File? = null
        var stateJournalFile: File? = null
        var channel: FileChannel? = null
        var raf: RandomAccessFile? = null
        var runnerJob: Job? = null

        fun snapshot(): DownloadJobState = DownloadJobState(
            id = id,
            url = resolvedUrl,
            fileName = fileName,
            category = category,
            status = status,
            totalBytes = totalBytes,
            downloadedBytes = counters.downloadedBytes.get(),
            speedBps = speedBps,
            peakSpeedBps = peakSpeedBps,
            maxConnections = maxConnections,
            effectiveConnections = effectiveMaxConnections,
            activeWorkers = counters.activeWorkers.get(),
            hedgeWins = counters.hedgeWins.get(),
            recycleCount = counters.recycleCount.get(),
            sha256 = sha256,
            publicPath = publicPath,
            publicUri = publicUri,
            error = error
        )
    }

    init {
        stagingRoot.mkdirs()
        restorePersistedJournals()
    }

    fun enqueue(
        url: String,
        maxConnections: Int = 128,
        fileName: String? = null,
        headers: Map<String, String> = emptyMap(),
        startImmediately: Boolean = true,
        autoMax: Boolean = false
    ): String {
        val cleanUrl = url.trim()
        val id = FormatCatalog.newId()
        val job = ManagedJob(id, cleanUrl, maxConnections.coerceIn(1, 128), fileName, headers, autoMax)
        jobs[id] = job
        emitStates()
        if (startImmediately) start(id)
        return id
    }

    fun start(id: String) {
        val job = jobs[id] ?: return
        if (job.runnerJob?.isActive == true ||
            job.status == JobStatus.DOWNLOADING ||
            job.status == JobStatus.PROBING ||
            job.status == JobStatus.COMPLETED
        ) return
        job.pausedOrStopped.set(false)
        job.error = null
        job.rateLimitUntil = 0L
        job.effectiveMaxConnections = job.maxConnections.coerceIn(1, 128)
        synchronized(job.segments) {
            job.segments.forEach {
                it.retries = 0
                if (it.status == "downloading") it.status = "pending"
            }
        }
        job.status = JobStatus.PROBING
        emitStates()
        job.runnerJob = scope.launch { executeJob(job) }
    }

    fun restart(id: String) {
        val job = jobs[id] ?: return
        if (!job.rawUrl.startsWith("http://", ignoreCase = true) && !job.rawUrl.startsWith("https://", ignoreCase = true)) {
            job.error = "Không thể tải lại tệp không có URL HTTP/HTTPS hợp lệ"
            job.status = JobStatus.ERROR
            emitStates()
            return
        }
        val prevRunner = job.runnerJob
        job.pausedOrStopped.set(true)
        disconnectAllConnections(job)
        job.status = JobStatus.QUEUED
        job.speedBps = 0L
        job.error = null
        emitStates()
        job.runnerJob = scope.launch {
            runCatching { prevRunner?.cancelAndJoin() }
            closeFileHandles(job)
            job.stagingFile?.delete()
            job.stateJournalFile?.delete()
            synchronized(job.segments) { job.segments.clear() }
            job.counters.downloadedBytes.set(0L)
            job.counters.activeWorkers.set(0)
            job.counters.hedgeWins.set(0)
            job.counters.recycleCount.set(0)
            job.counters.completedSinceDecrease.set(0)
            job.totalBytes = 0L
            job.peakSpeedBps = 0L
            job.sha256 = ""
            job.publicPath = ""
            job.publicUri = ""
            job.rateLimitUntil = 0L
            job.effectiveMaxConnections = job.maxConnections.coerceIn(1, 128)
            job.pausedOrStopped.set(false)
            job.status = JobStatus.PROBING
            emitStates()
            executeJob(job)
        }
    }

    fun pause(id: String) {
        val job = jobs[id] ?: return
        if (job.status == JobStatus.COMPLETED || job.status == JobStatus.CANCELED) return
        val prevRunner = job.runnerJob
        job.pausedOrStopped.set(true)
        job.status = JobStatus.PAUSED
        job.speedBps = 0L
        disconnectAllConnections(job)
        prevRunner?.cancel()
        emitStates()
        scope.launch(ioDispatcher) {
            runCatching { prevRunner?.cancelAndJoin() }
            if (job.status == JobStatus.PAUSED) {
                saveStateJournal(job)
                closeFileHandles(job)
            }
        }
    }

    fun pauseAll() {
        jobs.keys.forEach { id ->
            val st = jobs[id]?.status
            if (st == JobStatus.DOWNLOADING || st == JobStatus.PROBING) pause(id)
        }
    }

    fun deleteBatch(ids: Collection<String>) {
        val removed = mutableListOf<ManagedJob>()
        for (id in ids) {
            val job = jobs.remove(id) ?: continue
            job.pausedOrStopped.set(true)
            job.status = JobStatus.CANCELED
            disconnectAllConnections(job)
            job.runnerJob?.cancel()
            removed.add(job)
        }
        emitStates()
        if (removed.isNotEmpty()) {
            scope.launch(ioDispatcher) {
                for (job in removed) {
                    runCatching { job.runnerJob?.cancelAndJoin() }
                    closeFileHandles(job)
                    job.stagingFile?.delete()
                    job.stateJournalFile?.delete()
                    job.stateJournalFile?.let { jf ->
                        File(jf.parentFile, "${jf.name}.tmp").delete()
                        File(jf.parentFile, "${jf.name}.bak").delete()
                    }
                }
            }
        }
    }

    private fun disconnectAllConnections(job: ManagedJob) {
        val snap = job.activeConnections.toList()
        job.activeConnections.clear()
        job.segmentConnections.clear()
        for (c in snap) {
            runCatching { c.disconnect() }
        }
    }

    fun shutdown() {
        pauseAll()
        scope.cancel()
    }

    private fun resolveUniqueStagingFile(catDir: File, desiredName: String, jobId: String): File {
        val existing = File(catDir, desiredName)
        val usedByOther = jobs.values.any { it.id != jobId && it.stagingFile?.absolutePath == existing.absolutePath }
        if (!usedByOther) return existing
        val dot = desiredName.lastIndexOf('.')
        val stem = if (dot > 0) desiredName.substring(0, dot) else desiredName
        val ext = if (dot > 0) desiredName.substring(dot) else ""
        for (n in 1..999) {
            val candidate = File(catDir, "${stem}_($n)$ext")
            val collision = candidate.exists() || jobs.values.any { it.id != jobId && it.stagingFile?.absolutePath == candidate.absolutePath }
            if (!collision) return candidate
        }
        return File(catDir, "${stem}_${jobId}$ext")
    }

    private suspend fun executeJob(job: ManagedJob) {
        jobSlots.withPermit {
            try {
                withContext(ioDispatcher) {
                    assertSafeRemoteUrl(job.rawUrl)
                    val cloudResolved = resolveCloudDirectUrl(job.rawUrl)
                    if (cloudResolved != job.rawUrl) {
                        job.customHeaders = headersForOrigin(job.rawUrl, cloudResolved, job.customHeaders)
                        job.resolvedUrl = cloudResolved
                    }
                    if (isHlsManifestUrl(job.resolvedUrl)) {
                        executeHlsDownload(job)
                        return@withContext
                    }
                    if (isIpswUrl(job.resolvedUrl)) {
                        resolveIpswUrl(job)
                    }
                    probeUrl(job)
                    discoverEdgeIps(job)

                    job.category = FormatCatalog.categorize(job.fileName, job.resolvedUrl)
                    val catDir = File(stagingRoot, job.category).apply { mkdirs() }
                    val target = job.stagingFile ?: resolveUniqueStagingFile(catDir, job.fileName, job.id)
                    job.fileName = target.name
                    job.stagingFile = target
                    job.stateJournalFile = File(catDir, "${target.name}.hyper.json")

                    val loadedJournal = tryLoadStateJournal(job)
                    if (!loadedJournal) {
                        initSegments(job)
                    }
                    openPreallocatedChannel(job, target)
                }

                if (job.pausedOrStopped.get()) return@withPermit
                if (job.status == JobStatus.COMPLETED) {
                    emitStates()
                    return@withPermit
                }
                job.status = JobStatus.DOWNLOADING
                emitStates()

                runWorkersLoop(job)

                if (job.pausedOrStopped.get()) return@withPermit

                withContext(ioDispatcher) {
                    val target = job.stagingFile ?: return@withContext
                    closeFileHandles(job)
                    job.sha256 = computeSha256(target)
                    val (pubPath, pubUri) = exportToPublicDownloads(target, job.fileName, job.category)
                    job.publicPath = pubPath
                    job.publicUri = pubUri
                    job.stateJournalFile?.delete()
                    job.stateJournalFile?.let { jf ->
                        File(jf.parentFile, "${jf.name}.tmp").delete()
                        File(jf.parentFile, "${jf.name}.bak").delete()
                    }
                }
                job.speedBps = 0L
                job.status = JobStatus.COMPLETED
                emitStates()
            } catch (ce: CancellationException) {
                if (!job.pausedOrStopped.get() && job.status != JobStatus.CANCELED && job.status != JobStatus.PAUSED) {
                    job.status = JobStatus.PAUSED
                }
                if (job.status != JobStatus.CANCELED) {
                    saveStateJournal(job)
                }
                closeFileHandles(job)
                emitStates()
            } catch (e: Exception) {
                if (job.pausedOrStopped.get() || job.status == JobStatus.CANCELED || job.status == JobStatus.PAUSED) {
                    closeFileHandles(job)
                    return@withPermit
                }
                job.status = JobStatus.ERROR
                job.error = e.message ?: e.javaClass.simpleName
                job.speedBps = 0L
                saveStateJournal(job)
                closeFileHandles(job)
                emitStates()
            }
        }
    }

    private fun isPrivateAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress
        ) return true
        val bytes = addr.address
        if (addr is Inet4Address && bytes.size == 4) {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            if (b0 == 0 || b0 == 10 || b0 == 127) return true
            if (b0 == 100 && b1 in 64..127) return true
            if (b0 == 169 && b1 == 254) return true
            if (b0 == 172 && b1 in 16..31) return true
            if (b0 == 192 && b1 == 168) return true
            if (b0 >= 224) return true
        } else if (addr is Inet6Address && bytes.size == 16) {
            val b0 = bytes[0].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return true // fc00::/7 ULA
            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            val isMappedV4 = (0..9).all { bytes[it] == 0.toByte() } && bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
            if (isMappedV4) {
                val v4 = InetAddress.getByAddress(bytes.copyOfRange(12, 16))
                return isPrivateAddress(v4)
            }
        }
        return false
    }

    private fun assertSafeRemoteUrl(urlStr: String) {
        val parsed = URL(urlStr)
        val proto = parsed.protocol.lowercase()
        if (proto != "http" && proto != "https") {
            throw SecurityException("Chỉ hỗ trợ giao thức http/https")
        }
        if (allowLocalhostForTests) return
        val host = parsed.host.lowercase()
        if (host.isBlank() || host == "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
            throw SecurityException("Địa chỉ máy chủ nội bộ bị chặn (SSRF Guard)")
        }
        val addrs = InetAddress.getAllByName(host)
        if (addrs.isEmpty() || addrs.any { isPrivateAddress(it) }) {
            throw SecurityException("Không được phép tải từ IP nội bộ/loopback (SSRF Guard)")
        }
    }

    private fun openConnectionFollowingRedirects(
        startUrl: String,
        method: String,
        baseHeaders: Map<String, String>,
        extraHeaders: Map<String, String>,
        timeoutMs: Int,
        maxRedirects: Int = 8,
        credentialOriginUrl: String = startUrl
    ): Pair<HttpURLConnection, String> {
        var currentUrl = startUrl
        val origParsed = URL(credentialOriginUrl)
        val origOrigin = "${origParsed.protocol.lowercase()}://${origParsed.host.lowercase()}:${if (origParsed.port >= 0) origParsed.port else origParsed.defaultPort}"

        for (hop in 0..maxRedirects) {
            assertSafeRemoteUrl(currentUrl)
            val curParsed = URL(currentUrl)
            val curOrigin = "${curParsed.protocol.lowercase()}://${curParsed.host.lowercase()}:${if (curParsed.port >= 0) curParsed.port else curParsed.defaultPort}"
            val sameOrigin = curOrigin == origOrigin

            val conn = (curParsed.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                instanceFollowRedirects = false
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                setRequestProperty("User-Agent", USER_AGENT)
                baseHeaders.forEach { (k, v) ->
                    val lk = k.lowercase()
                    if (sameOrigin || !SENSITIVE_HEADERS.contains(lk)) {
                        setRequestProperty(k, v)
                    }
                }
                extraHeaders.forEach { (k, v) -> setRequestProperty(k, v) }
            }

            val code = conn.responseCode
            if (code in listOf(301, 302, 303, 307, 308)) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank()) throw IllegalStateException("Redirect $code thiếu Location")
                currentUrl = URL(curParsed, loc).toString()
                continue
            }
            return conn to currentUrl
        }
        throw IllegalStateException("Quá số lần chuyển hướng tối đa ($maxRedirects)")
    }

    private fun isHlsManifestUrl(url: String): Boolean =
        Regex("^https?://[^?#]+\\.m3u8(?:$|[?#])", RegexOption.IGNORE_CASE).containsMatchIn(url)

    private fun headersForOrigin(origUrl: String, targetUrl: String, baseHeaders: Map<String, String>): Map<String, String> {
        val orig = runCatching { URL(origUrl) }.getOrNull() ?: return emptyMap()
        val tgt = runCatching { URL(targetUrl) }.getOrNull() ?: return emptyMap()
        val origKey = "${orig.protocol.lowercase()}://${orig.host.lowercase()}:${if (orig.port >= 0) orig.port else orig.defaultPort}"
        val tgtKey = "${tgt.protocol.lowercase()}://${tgt.host.lowercase()}:${if (tgt.port >= 0) tgt.port else tgt.defaultPort}"
        if (origKey == tgtKey) return baseHeaders
        return baseHeaders.filterKeys { k -> !SENSITIVE_HEADERS.contains(k.lowercase()) }
    }

    private fun executeHlsDownload(job: ManagedJob) {
        val manifestUrl = job.resolvedUrl
        val masterHeaders = headersForOrigin(job.rawUrl, manifestUrl, job.customHeaders)
        val (masterConn, masterFinalUrl) = openConnectionFollowingRedirects(manifestUrl, "GET", masterHeaders, emptyMap(), 15000)
        val masterText = try {
            if (masterConn.responseCode !in 200..299) throw IllegalStateException("HTTP ${masterConn.responseCode} khi tải HLS master playlist")
            masterConn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            masterConn.disconnect()
        }

        var mediaUrl = masterFinalUrl
        var mediaText = masterText
        if (masterText.contains("#EXT-X-STREAM-INF")) {
            if (Regex("""#EXT-X-MEDIA:[^\r\n]*TYPE=AUDIO[^\r\n]*URI=""", RegexOption.IGNORE_CASE).containsMatchIn(masterText)) {
                throw UnsupportedOperationException("Android chưa hỗ trợ luồng HLS có kênh âm thanh tách rời (#EXT-X-MEDIA:TYPE=AUDIO); vui lòng tải bằng Duytai Desktop")
            }
            val variantUrl = selectBestHlsVariant(masterText, masterFinalUrl)
            if (variantUrl != null) {
                val varHeaders = headersForOrigin(job.rawUrl, variantUrl, job.customHeaders)
                val (varConn, varFinalUrl) = openConnectionFollowingRedirects(variantUrl, "GET", varHeaders, emptyMap(), 15000)
                mediaUrl = varFinalUrl
                mediaText = try {
                    if (varConn.responseCode !in 200..299) throw IllegalStateException("HTTP ${varConn.responseCode} khi tải HLS media playlist")
                    varConn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                } finally {
                    varConn.disconnect()
                }
            }
        }
        // Fail closed on HLS features not yet implemented in Android engine (prevents silent corrupt output)
        if (Regex("#EXT-X-KEY:(?!.*METHOD=NONE)", RegexOption.IGNORE_CASE).containsMatchIn(mediaText)) {
            throw UnsupportedOperationException("Android chưa hỗ trợ luồng HLS mã hóa (#EXT-X-KEY); vui lòng tải bằng Duytai Desktop")
        }
        if (mediaText.contains("#EXT-X-BYTERANGE:", ignoreCase = true) || mediaText.contains("#EXT-X-MAP:", ignoreCase = true)) {
            throw UnsupportedOperationException("Android chưa hỗ trợ luồng HLS byte-range/fMP4 (#EXT-X-BYTERANGE/#EXT-X-MAP); vui lòng tải bằng Duytai Desktop")
        }
        if (!Regex("""#EXT-X-ENDLIST\b""", RegexOption.IGNORE_CASE).containsMatchIn(mediaText)) {
            throw UnsupportedOperationException("Android chưa hỗ trợ ghi luồng HLS trực tiếp (không có #EXT-X-ENDLIST); vui lòng tải bằng Duytai Desktop")
        }
        val segUrls = parseHlsMediaSegments(mediaText, mediaUrl)
        if (segUrls.isEmpty()) throw IllegalStateException("Playlist HLS không có phân đoạn hợp lệ")
        if (job.fileName.endsWith(".m3u8", ignoreCase = true) || job.fileName == "download.bin") {
            job.fileName = job.fileName.replace(Regex("\\.m3u8$", RegexOption.IGNORE_CASE), "") + ".ts"
        }
        job.category = "Video"
        val catDir = File(stagingRoot, job.category).apply { mkdirs() }
        val target = resolveUniqueStagingFile(catDir, job.fileName, job.id)
        job.fileName = target.name
        job.stagingFile = target
        job.status = JobStatus.DOWNLOADING
        emitStates()

        val buf = ByteArray(256 * 1024)
        var total = 0L
        target.outputStream().use { out ->
            for (segUrl in segUrls) {
                if (job.pausedOrStopped.get()) return
                assertSafeRemoteUrl(segUrl)
                val segHeaders = headersForOrigin(job.rawUrl, segUrl, job.customHeaders)
                val (conn, _) = openConnectionFollowingRedirects(segUrl, "GET", segHeaders, emptyMap(), 15000)
                try {
                    if (conn.responseCode !in 200..299) throw IllegalStateException("HTTP ${conn.responseCode} khi tải phân đoạn HLS")
                    conn.inputStream.use { inp ->
                        while (!job.pausedOrStopped.get()) {
                            val n = inp.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            total += n
                            job.counters.downloadedBytes.set(total)
                        }
                    }
                } finally {
                    conn.disconnect()
                }
            }
            out.fd.sync()
        }
        if (job.pausedOrStopped.get()) return
        job.totalBytes = total
        job.sha256 = computeSha256(target)
        val (pubPath, pubUri) = exportToPublicDownloads(target, job.fileName, job.category)
        job.publicPath = pubPath
        job.publicUri = pubUri
        job.speedBps = 0L
        job.status = JobStatus.COMPLETED
    }

    private fun isIpswUrl(url: String): Boolean =
        Regex("""^https?://(www\.)?ipsw\.me/download/([^/]+)/([^/?#]+)""", RegexOption.IGNORE_CASE).containsMatchIn(url)

    private fun resolveIpswUrl(job: ManagedJob) {
        val m = Regex("""^https?://(www\.)?ipsw\.me/download/([^/]+)/([^/?#]+)""", RegexOption.IGNORE_CASE).find(job.rawUrl)
            ?: return
        val apiUrl = "https://api.ipsw.me/v4/ipsw/${m.groupValues[2]}/${m.groupValues[3]}"
        val (conn, _) = openConnectionFollowingRedirects(apiUrl, "GET", emptyMap(), mapOf("Accept" to "application/json"), 15_000)
        try {
            if (conn.responseCode !in 200..299) return
            val raw = conn.inputStream.bufferedReader().readText()
            val json = JSONObject(raw)
            val direct = json.optString("url", "")
            if (direct.startsWith("http://", true) || direct.startsWith("https://", true)) {
                assertSafeRemoteUrl(direct)
                job.resolvedUrl = direct
                val remoteName = URL(direct).path.substringAfterLast('/')
                if (remoteName.isNotBlank() && job.customFileName.isNullOrBlank()) {
                    job.fileName = FormatCatalog.sanitizeFileName(remoteName)
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun probeUrl(job: ManagedJob) {
        var headLen = -1L
        runCatching {
            val (headConn, finalUrl) = openConnectionFollowingRedirects(
                job.resolvedUrl, "HEAD", job.initialHeaders, emptyMap(), 12_000, credentialOriginUrl = job.initialOriginUrl
            )
            try {
                val code = headConn.responseCode
                job.resolvedUrl = finalUrl
                job.customHeaders = headersForOrigin(job.initialOriginUrl, finalUrl, job.initialHeaders)
                val len = headConn.contentLengthLong
                val rangesHeader = headConn.getHeaderField("Accept-Ranges") ?: ""
                val disp = headConn.getHeaderField("Content-Disposition")
                applyContentDisposition(job, disp)
                headConn.getHeaderField("ETag")?.takeIf { it.isNotBlank() }?.let { job.etag = it }
                headConn.getHeaderField("Last-Modified")?.takeIf { it.isNotBlank() }?.let { job.lastModified = it }
                if (code in 200..299 && len > 0) {
                    headLen = len
                    if (rangesHeader.contains("bytes", ignoreCase = true)) {
                        job.totalBytes = len
                        job.acceptRanges = true
                        return
                    }
                }
            } finally {
                headConn.disconnect()
            }
        }

        val (rangeConn, finalUrl) = openConnectionFollowingRedirects(
            job.resolvedUrl, "GET", job.initialHeaders, mapOf("Range" to "bytes=0-0"), 12_000, credentialOriginUrl = job.initialOriginUrl
        )
        try {
            val code = rangeConn.responseCode
            if (code >= 400) {
                throw IllegalStateException("Máy chủ trả về lỗi HTTP $code")
            }
            job.resolvedUrl = finalUrl
            job.customHeaders = headersForOrigin(job.initialOriginUrl, finalUrl, job.initialHeaders)
            applyContentDisposition(job, rangeConn.getHeaderField("Content-Disposition"))
            rangeConn.getHeaderField("ETag")?.takeIf { it.isNotBlank() }?.let { job.etag = it }
            rangeConn.getHeaderField("Last-Modified")?.takeIf { it.isNotBlank() }?.let { job.lastModified = it }
            val contentRange = rangeConn.getHeaderField("Content-Range") ?: ""
            val crMatch = Regex("""bytes\s+0-\d+/(\d+)""", RegexOption.IGNORE_CASE).find(contentRange)
            if (code == 206 && crMatch != null) {
                job.totalBytes = crMatch.groupValues[1].toLong()
                job.acceptRanges = true
            } else {
                job.totalBytes = max(0L, if (rangeConn.contentLengthLong > 0) rangeConn.contentLengthLong else headLen)
                job.acceptRanges = false
            }
        } finally {
            rangeConn.disconnect()
        }
    }

    private fun applyContentDisposition(job: ManagedJob, disp: String?) {
        if (disp.isNullOrBlank() || !job.customFileName.isNullOrBlank()) return
        val utf8Match = Regex("""filename\*\s*=\s*UTF-8''([^;\r\n]+)""", RegexOption.IGNORE_CASE).find(disp)
        val plainMatch = Regex("""filename\s*=\s*"?([^";\r\n]+)"?""", RegexOption.IGNORE_CASE).find(disp)
        val raw = utf8Match?.groupValues?.get(1) ?: plainMatch?.groupValues?.get(1) ?: return
        val decoded = java.net.URLDecoder.decode(raw, "UTF-8")
        if (decoded.isNotBlank()) job.fileName = FormatCatalog.sanitizeFileName(decoded)
    }

    private fun discoverEdgeIps(job: ManagedJob) {
        runCatching {
            val host = URL(job.resolvedUrl).host
            val addrs = InetAddress.getAllByName(host).mapNotNull { it.hostAddress }.distinct()
            if (addrs.isNotEmpty()) job.cdnIps = addrs
        }
    }

    private fun initSegments(job: ManagedJob) {
        job.segments.clear()
        if (!job.acceptRanges || job.totalBytes <= 256 * 1024) {
            val end = if (job.totalBytes > 0) job.totalBytes - 1 else -1L
            job.segments.add(SegmentState(0, 0L, 0L, end))
            return
        }
        // SmartCap parity with desktop: <256KB→1 | <2MB→≤16 | <16MB→≤32 | ≥16MB→full max
        val smartCap = when {
            job.totalBytes < 2L * 1024 * 1024 -> min(job.maxConnections, 16)
            job.totalBytes < 16L * 1024 * 1024 -> min(job.maxConnections, 32)
            else -> job.maxConnections
        }.coerceIn(1, 128)
        job.effectiveMaxConnections = if (job.autoMax) min(4, smartCap) else smartCap
        val extreme = job.maxConnections >= 128 && smartCap >= 64
        val minChunk = if (extreme) 128 * 1024L else 512 * 1024L
        val count = min(smartCap.toLong(), max(1L, job.totalBytes / minChunk)).toInt().coerceAtLeast(1)
        val chunkSize = job.totalBytes / count
        for (i in 0 until count) {
            val start = i * chunkSize
            val end = if (i == count - 1) job.totalBytes - 1 else (i + 1) * chunkSize - 1
            job.segments.add(SegmentState(i, start, start, end))
        }
    }

    private fun openPreallocatedChannel(job: ManagedJob, file: File) {
        val existed = file.exists()
        val raf = RandomAccessFile(file, "rw")
        if (!existed && job.totalBytes > 0 && raf.length() != job.totalBytes) {
            raf.setLength(job.totalBytes)
        }
        job.raf = raf
        job.channel = raf.channel
    }

    private suspend fun runWorkersLoop(job: ManagedJob) = coroutineScope {
        val activeJobs = ConcurrentHashMap<Int, Job>()
        var lastBytes = job.counters.downloadedBytes.get()
        var lastTick = System.currentTimeMillis()
        var lastJournalAt = lastTick
        var autoState = AutoMaxState()

        while (isActive && !job.pausedOrStopped.get()) {
            val now = System.currentTimeMillis()
            if (now >= job.rateLimitUntil) {
                synchronized(job.segments) {
                    val limit = job.effectiveMaxConnections
                    for (seg in job.segments) {
                        if (seg.status == "pending" && activeJobs.size < limit) {
                            seg.status = "downloading"
                            seg.generation++
                            val workerGen = seg.generation
                            seg.lastDataAt = now
                            activeJobs[seg.id] = launch(ioDispatcher) { runSegmentWorker(job, seg, workerGen, activeJobs) }
                        }
                    }
                    while (job.acceptRanges && activeJobs.size < limit) {
                        val stolen = tryStealLargestSegmentLocked(job) ?: break
                        stolen.status = "downloading"
                        stolen.generation++
                        val workerGen = stolen.generation
                        stolen.lastDataAt = now
                        activeJobs[stolen.id] = launch(ioDispatcher) { runSegmentWorker(job, stolen, workerGen, activeJobs) }
                    }
                }
            }

            // Telemetry + smoothed 2s sliding speed window + bounded Hedged Watchdog every 450ms
            val dt = max(100L, now - lastTick)
            val currBytes = job.counters.downloadedBytes.get()
            val instantBps = ((currBytes - lastBytes) * 1000L) / dt
            val smoothedBps = if (job.speedBps > 0L) ((job.speedBps * 65L) + (instantBps * 35L)) / 100L else instantBps
            job.speedBps = smoothedBps
            if (smoothedBps > job.peakSpeedBps) job.peakSpeedBps = smoothedBps
            lastBytes = currBytes
            lastTick = now

            if (job.acceptRanges && now - job.rateLimitUntil > 0) {
                val snapSegs = synchronized(job.segments) { job.segments.filter { it.status == "downloading" } }
                val avgSpd = if (snapSegs.size >= 2) smoothedBps / snapSegs.size else 0L
                val tailZone = job.totalBytes > 0 && (currBytes.toDouble() / job.totalBytes) >= 0.96
                var activeHedges = snapSegs.count { it.hedging }
                for (seg in snapSegs) {
                    val rem = seg.end - seg.current + 1
                    val idleMs = now - seg.lastDataAt
                    val hedgeNeeded = !seg.hedging && activeHedges < 4 && (
                        (idleMs > 900 && rem > 128 * 1024) ||
                            (tailZone && rem > 128 * 1024 && avgSpd > 0 && seg.speedBps < maxOf(64L * 1024L, avgSpd / 4L))
                        )
                    if (hedgeNeeded && activeJobs.size < job.effectiveMaxConnections + 2) {
                        activeHedges++
                        launchHedgedRace(this, job, seg, activeJobs)
                    }
                    if (idleMs > 3500 && rem > 0) {
                        synchronized(job.segments) {
                            seg.generation++
                            seg.lastDataAt = now
                            if (seg.status == "downloading") seg.status = "pending"
                        }
                        job.counters.recycleCount.incrementAndGet()
                        job.segmentConnections.remove(seg.id)?.let { runCatching { it.disconnect() } }
                        activeJobs.remove(seg.id)?.cancel()
                    }
                }
            }

            if (job.autoMax && job.acceptRanges && now >= job.rateLimitUntil) {
                val smartCap = when {
                    job.totalBytes < 2L * 1024 * 1024 -> min(job.maxConnections, 16)
                    job.totalBytes < 16L * 1024 * 1024 -> min(job.maxConnections, 32)
                    else -> job.maxConnections
                }.coerceIn(1, 128)
                val avgRtt = if (job.edgeLatencyEwma.isNotEmpty()) job.edgeLatencyEwma.values.average().toLong() else 400L
                val (nextConns, nextState) = stepAutoMax(
                    currentConns = job.effectiveMaxConnections,
                    cap = smartCap,
                    nowMs = now,
                    bytes = currBytes,
                    remainingBytes = max(0L, job.totalBytes - currBytes),
                    rttMs = avgRtt,
                    state = autoState
                )
                job.effectiveMaxConnections = nextConns
                autoState = nextState
            }

            if (now - lastJournalAt > 15_000L) {
                lastJournalAt = now
                saveStateJournal(job, forceSync = false)
            }

            val allDone = synchronized(job.segments) {
                job.segments.isNotEmpty() && job.segments.all { it.status == "completed" }
            }
            emitStates()
            if (allDone && activeJobs.isEmpty()) break
            delay(450)
        }
    }

    private fun tryStealLargestSegmentLocked(job: ManagedJob): SegmentState? {
        if (job.segments.size >= 1024) return null
        val largest = job.segments
            .filter { it.status == "downloading" && it.end > it.current }
            .maxByOrNull { it.end - it.current + 1 } ?: return null
        val remaining = largest.end - largest.current + 1
        val isTail = job.totalBytes > 0 && (job.counters.downloadedBytes.get().toDouble() / job.totalBytes) > 0.80
        val minSplit = if (isTail) 256 * 1024L else 512 * 1024L
        if (remaining < minSplit * 2) return null

        val mid = largest.current + (remaining / 2)
        val stolen = SegmentState(
            id = job.segments.size,
            start = mid,
            current = mid,
            end = largest.end,
            status = "pending"
        )
        largest.end = mid - 1
        job.segments.add(stolen)
        return stolen
    }

    internal fun validate206ContentRange(
        header: String?,
        expectedStart: Long,
        expectedEnd: Long,
        knownTotal: Long
    ): Boolean {
        if (header.isNullOrBlank()) return false
        val m = Regex("""bytes\s+(\d+)-(\d+)/(\d+|\*)""", RegexOption.IGNORE_CASE).find(header.trim()) ?: return false
        val respStart = m.groupValues[1].toLongOrNull() ?: return false
        val respEnd = m.groupValues[2].toLongOrNull() ?: return false
        val totalRaw = m.groupValues[3]
        if (respStart != expectedStart) return false
        if (expectedEnd >= expectedStart && respEnd < expectedStart) return false
        if (totalRaw != "*" && knownTotal > 0) {
            val respTotal = totalRaw.toLongOrNull() ?: return false
            if (respTotal != knownTotal) return false
        }
        return true
    }

    private fun launchHedgedRace(
        parentScope: CoroutineScope,
        job: ManagedJob,
        seg: SegmentState,
        activeJobs: ConcurrentHashMap<Int, Job>
    ) {
        seg.hedging = true
        parentScope.launch(ioDispatcher) {
            var conn: HttpURLConnection? = null
            var won = false
            var hedgeGen = -1
            try {
                val (raceStart, raceEnd) = synchronized(job.segments) { seg.current to seg.end }
                if (raceStart > raceEnd) return@launch
                conn = openRangeConnection(job, raceStart, raceEnd, timeoutMs = 3500)
                job.activeConnections.add(conn)
                val code = conn.responseCode
                if (code != 206) return@launch
                if (!validate206ContentRange(conn.getHeaderField("Content-Range"), raceStart, raceEnd, job.totalBytes)) {
                    return@launch
                }
                val input = conn.inputStream
                val buf = ByteArray(256 * 1024)
                val firstRead = input.read(buf)
                var losingConn: HttpURLConnection? = null
                var clampedFirst = 0
                val wonRace = synchronized(job.segments) {
                    if (firstRead > 0 && raceStart == seg.current && seg.status == "downloading" && !job.pausedOrStopped.get()) {
                        clampedFirst = if (seg.end >= 0) min(firstRead.toLong(), seg.end - seg.current + 1).toInt() else firstRead
                        if (clampedFirst <= 0) return@synchronized false
                        seg.generation++
                        hedgeGen = seg.generation
                        losingConn = job.segmentConnections.put(seg.id, conn)
                        activeJobs.put(seg.id, coroutineContext[Job]!!)?.cancel()
                        true
                    } else {
                        false
                    }
                }
                losingConn?.let { runCatching { it.disconnect() } }
                if (wonRace) {
                    won = true
                    job.counters.hedgeWins.incrementAndGet()
                    job.counters.recycleCount.incrementAndGet()
                    writeSegmentSlice(job, seg, hedgeGen, buf, clampedFirst)
                    streamIntoChannel(job, seg, hedgeGen, input, buf)
                    synchronized(job.segments) {
                        if (seg.generation == hedgeGen) {
                            if (seg.end < 0 || seg.current > seg.end) {
                                seg.status = "completed"
                            } else if (!job.pausedOrStopped.get()) {
                                seg.status = "pending"
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                seg.hedging = false
                if (conn != null) {
                    job.activeConnections.remove(conn)
                    if (won) job.segmentConnections.remove(seg.id, conn)
                    conn.disconnect()
                }
                if (won) {
                    val myJob = coroutineContext[Job]
                    if (myJob != null) activeJobs.remove(seg.id, myJob)
                }
            }
        }
    }

    private suspend fun runSegmentWorker(
        job: ManagedJob,
        seg: SegmentState,
        workerGen: Int,
        activeJobs: ConcurrentHashMap<Int, Job>
    ) {
        job.counters.activeWorkers.incrementAndGet()
        var conn: HttpURLConnection? = null
        try {
            val (reqStart, reqEnd) = synchronized(job.segments) {
                if (seg.generation != workerGen) return
                if (!job.acceptRanges) {
                    seg.current = 0L
                    job.counters.downloadedBytes.set(0L)
                }
                seg.current to seg.end
            }
            if (reqEnd >= 0 && reqStart > reqEnd) {
                synchronized(job.segments) { if (seg.generation == workerGen) seg.status = "completed" }
                return
            }
            val t0 = System.nanoTime()
            conn = openRangeConnection(job, if (job.acceptRanges) reqStart else -1L, if (job.acceptRanges) reqEnd else -1L, timeoutMs = 30_000)
            job.activeConnections.add(conn)
            job.segmentConnections[seg.id] = conn
            val code = conn.responseCode
            if (code == 429 || code == 503) {
                job.counters.completedSinceDecrease.set(0)
                job.effectiveMaxConnections = max(4, job.effectiveMaxConnections / 2)
                val retryAfterSec = conn.getHeaderField("Retry-After")?.toLongOrNull() ?: (seg.retries + 1L)
                job.rateLimitUntil = max(job.rateLimitUntil, System.currentTimeMillis() + min(8000L, retryAfterSec * 1000L))
                val tooMany = synchronized(job.segments) {
                    seg.retries++
                    if (seg.retries > 25) true else {
                        if (seg.generation == workerGen) seg.status = "pending"
                        false
                    }
                }
                if (tooMany) throw IllegalStateException("HTTP $code quá số lần thử lại (25)")
                return
            }
            if (job.acceptRanges && reqStart > 0 && code == 200) {
                throw IllegalStateException("HTTP 200 on ranged segment (Range not honored)")
            }
            if (job.acceptRanges && code == 206) {
                val cr = conn.getHeaderField("Content-Range")
                if (!validate206ContentRange(cr, reqStart, reqEnd, job.totalBytes)) {
                    throw IllegalStateException("HTTP 206 Content-Range không khớp ($cr)")
                }
            }
            if (code !in 200..299) throw IllegalStateException("HTTP $code")

            val firstByteMs = (System.nanoTime() - t0) / 1_000_000.0
            val hostIp = job.cdnIps.firstOrNull() ?: "edge"
            job.edgeLatencyEwma.merge(hostIp, firstByteMs) { old, n -> 0.7 * old + 0.3 * n }
            seg.ip = hostIp

            val buf = ByteArray(256 * 1024)
            streamIntoChannel(job, seg, workerGen, conn.inputStream, buf)

            if (job.pausedOrStopped.get()) return
            synchronized(job.segments) {
                if (seg.generation != workerGen) return
                if (seg.end < 0 || seg.current > seg.end) {
                    seg.status = "completed"
                    seg.speedBps = 0L
                    val c = job.counters.completedSinceDecrease.incrementAndGet()
                    if (c >= 4 && job.effectiveMaxConnections < job.maxConnections) {
                        job.counters.completedSinceDecrease.set(0)
                        job.effectiveMaxConnections = min(job.maxConnections, job.effectiveMaxConnections + 2)
                    }
                } else {
                    seg.status = "pending"
                }
            }
        } catch (ce: CancellationException) {
            synchronized(job.segments) {
                if (seg.generation == workerGen && seg.status == "downloading") seg.status = "pending"
            }
        } catch (e: Exception) {
            val shouldThrow = synchronized(job.segments) {
                if (seg.generation != workerGen) return@synchronized false
                seg.retries++
                seg.speedBps = 0L
                seg.retries > 25 || job.pausedOrStopped.get()
            }
            if (!shouldThrow) {
                delay(min(10_000L, 500L * seg.retries))
                synchronized(job.segments) {
                    if (seg.generation == workerGen) seg.status = "pending"
                }
            } else if (!job.pausedOrStopped.get()) {
                throw e
            }
        } finally {
            if (conn != null) {
                job.activeConnections.remove(conn)
                job.segmentConnections.remove(seg.id, conn)
                conn.disconnect()
            }
            job.counters.activeWorkers.decrementAndGet()
            val myJob = currentCoroutineContext()[Job]
            if (myJob != null) activeJobs.remove(seg.id, myJob)
        }
    }

    private fun openRangeConnection(job: ManagedJob, start: Long, end: Long, timeoutMs: Int): HttpURLConnection {
        val extra = linkedMapOf("Connection" to "keep-alive")
        if (start >= 0 && end >= start) {
            extra["Range"] = "bytes=$start-$end"
        } else if (start >= 0 && end < 0) {
            extra["Range"] = "bytes=$start-"
        }
        if (start >= 0) {
            val validator = job.etag.ifBlank { job.lastModified }
            if (validator.isNotBlank()) extra["If-Range"] = validator
        }
        val (conn, _) = openConnectionFollowingRedirects(job.resolvedUrl, "GET", job.customHeaders, extra, timeoutMs)
        return conn
    }

    private suspend fun streamIntoChannel(
        job: ManagedJob,
        seg: SegmentState,
        expectedGen: Int,
        input: InputStream,
        buf: ByteArray
    ) {
        var winBytes = 0L
        var winStart = System.currentTimeMillis()
        while (currentCoroutineContext().isActive && !job.pausedOrStopped.get()) {
            val done = synchronized(job.segments) {
                seg.generation != expectedGen || (seg.end >= 0 && seg.current > seg.end)
            }
            if (done) break
            val read = input.read(buf)
            if (read <= 0) break
            val allowed = synchronized(job.segments) {
                if (seg.generation != expectedGen) 0
                else if (seg.end >= 0) min(read.toLong(), seg.end - seg.current + 1).toInt()
                else read
            }
            if (allowed <= 0) break
            if (!writeSegmentSlice(job, seg, expectedGen, buf, allowed)) break
            seg.retries = 0
            winBytes += allowed
            val now = System.currentTimeMillis()
            val dt = now - winStart
            if (dt >= 400) {
                seg.speedBps = (winBytes * 1000L) / dt
                winBytes = 0L
                winStart = now
            }
            seg.lastDataAt = now
        }
    }

    private fun writeSegmentSlice(
        job: ManagedJob,
        seg: SegmentState,
        expectedGen: Int,
        buf: ByteArray,
        len: Int
    ): Boolean {
        val ch = job.channel ?: return false
        val offset = synchronized(job.segments) {
            if (seg.generation != expectedGen) return false
            seg.current
        }
        val bb = ByteBuffer.wrap(buf, 0, len)
        var writtenPos = offset
        while (bb.hasRemaining()) {
            val n = ch.write(bb, writtenPos)
            if (n <= 0) break
            writtenPos += n
        }
        val delta = writtenPos - offset
        synchronized(job.segments) {
            if (seg.generation != expectedGen) return false
            seg.current = writtenPos
        }
        job.counters.downloadedBytes.addAndGet(delta)
        return true
    }

    private fun computeSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { inp ->
            val buf = ByteArray(256 * 1024)
            while (true) {
                val n = inp.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun exportToPublicDownloads(source: File, fileName: String, category: String): Pair<String, String> {
        val ctx = context ?: return (source.absolutePath to "")
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/Duytai/$category")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val resolver = ctx.contentResolver
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return (source.absolutePath to "")
                try {
                    val out = resolver.openOutputStream(uri)
                        ?: throw IllegalStateException("MediaStore openOutputStream returned null")
                    out.use { stream ->
                        source.inputStream().use { inp -> inp.copyTo(stream, 256 * 1024) }
                    }
                    values.clear()
                    values.put(MediaStore.Downloads.IS_PENDING, 0)
                    resolver.update(uri, values, null, null)
                    runCatching { source.delete() }
                    "Download/Duytai/$category/$fileName" to uri.toString()
                } catch (ex: Exception) {
                    runCatching { resolver.delete(uri, null, null) }
                    throw ex
                }
            } else {
                @Suppress("DEPRECATION")
                val destDir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "Duytai/$category").apply { mkdirs() }
                val dest = File(destDir, fileName)
                if (dest.canonicalPath != source.canonicalPath) {
                    source.copyTo(dest, overwrite = true)
                    runCatching { source.delete() }
                }
                dest.absolutePath to ""
            }
        } catch (_: Exception) {
            source.absolutePath to ""
        }
    }

    private fun saveStateJournal(job: ManagedJob, forceSync: Boolean = true) {
        val jf = job.stateJournalFile ?: return
        if (job.status == JobStatus.COMPLETED || job.status == JobStatus.CANCELED) return
        runCatching {
            val now = System.currentTimeMillis()
            if (forceSync || (now - job.lastSyncAtMs) >= 15_000L) {
                job.channel?.force(false)
                job.lastSyncAtMs = now
            }
            val arr = JSONArray()
            synchronized(job.segments) {
                for (s in job.segments) {
                    arr.put(JSONObject().apply {
                        put("id", s.id)
                        put("start", s.start)
                        put("current", s.current)
                        put("end", s.end)
                        put("status", if (s.end >= 0 && s.current > s.end) "completed" else "pending")
                    })
                }
            }
            val payload = JSONObject().apply {
                put("id", job.id)
                put("url", job.rawUrl)
                put("finalUrl", job.resolvedUrl)
                put("fileName", job.fileName)
                put("category", job.category)
                put("totalBytes", job.totalBytes)
                put("downloadedBytes", job.counters.downloadedBytes.get())
                put("acceptRanges", job.acceptRanges)
                put("etag", job.etag)
                put("lastModified", job.lastModified)
                put("maxConnections", job.maxConnections)
                put("segments", arr)
            }
            val tmp = File(jf.parentFile, "${jf.name}.tmp")
            val bak = File(jf.parentFile, "${jf.name}.bak")
            tmp.writeText(payload.toString())
            if (jf.exists()) {
                runCatching { jf.copyTo(bak, overwrite = true) }
            }
            if (!tmp.renameTo(jf)) {
                tmp.delete()
            }
        }
    }

    private fun tryLoadStateJournal(job: ManagedJob): Boolean {
        val jf = job.stateJournalFile ?: return false
        val sf = job.stagingFile ?: return false
        if (!sf.exists()) return false
        val bak = File(jf.parentFile, "${jf.name}.bak")
        val candidates = listOf(jf, bak).filter { it.exists() }
        for (candidate in candidates) {
            val loaded = runCatching {
                val payload = JSONObject(candidate.readText())
                if (!payload.optBoolean("acceptRanges", true) || !job.acceptRanges) return@runCatching false
                if (payload.optLong("totalBytes") != job.totalBytes) return@runCatching false
                val savedEtag = payload.optString("etag", "")
                if (savedEtag.isNotBlank() && job.etag.isNotBlank() &&
                    (savedEtag != job.etag || savedEtag.startsWith("W/", true) || job.etag.startsWith("W/", true))
                ) return@runCatching false
            val arr = payload.getJSONArray("segments")
            synchronized(job.segments) {
                job.segments.clear()
                var done = 0L
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val s = SegmentState(
                        id = o.getInt("id"),
                        start = o.getLong("start"),
                        current = o.getLong("current"),
                        end = o.getLong("end"),
                        status = if (o.optString("status") == "completed") "completed" else "pending"
                    )
                    done += max(0L, s.current - s.start)
                    job.segments.add(s)
                }
                job.counters.downloadedBytes.set(done)
            }
            true
        }.getOrDefault(false)
            if (loaded) return true
        }
        return false
    }

    private fun restorePersistedJournals() {
        stagingRoot.walkTopDown().filter { it.name.endsWith(".hyper.json") }.forEach { jf ->
            runCatching {
                val payload = JSONObject(jf.readText())
                val id = payload.optString("id").ifBlank { FormatCatalog.newId() }
                val rawUrl = payload.optString("url").ifBlank { payload.optString("finalUrl") }
                val finalUrl = payload.optString("finalUrl").ifBlank { rawUrl }
                val fn = payload.optString("fileName")
                val maxC = payload.optInt("maxConnections", 128)
                val job = ManagedJob(id, rawUrl, maxC, fn).apply {
                    resolvedUrl = finalUrl
                    totalBytes = payload.optLong("totalBytes", 0L)
                    counters.downloadedBytes.set(payload.optLong("downloadedBytes", 0L))
                    acceptRanges = payload.optBoolean("acceptRanges", true)
                    etag = payload.optString("etag", "")
                    lastModified = payload.optString("lastModified", "")
                    status = JobStatus.PAUSED
                    stagingFile = File(jf.parentFile, jf.name.removeSuffix(".hyper.json"))
                    stateJournalFile = jf
                    val arr = payload.optJSONArray("segments")
                    if (arr != null) {
                        var done = 0L
                        for (i in 0 until arr.length()) {
                            val o = arr.optJSONObject(i) ?: continue
                            val s = SegmentState(
                                id = o.optInt("id", i),
                                start = o.optLong("start", 0L),
                                current = o.optLong("current", 0L),
                                end = o.optLong("end", -1L),
                                status = if (o.optString("status") == "completed") "completed" else "pending"
                            )
                            done += max(0L, s.current - s.start)
                            segments.add(s)
                        }
                        if (done > 0L) counters.downloadedBytes.set(done)
                    }
                }
                jobs[id] = job
            }
        }
        emitStates()
    }

    private fun closeFileHandles(job: ManagedJob) {
        runCatching { job.channel?.close() }
        runCatching { job.raf?.close() }
        job.channel = null
        job.raf = null
    }

    private fun emitStates() {
        _jobList.value = jobs.values.map { it.snapshot() }
    }

    data class AutoMaxState(
        val atMs: Long = 0L,
        val bytes: Long = 0L,
        val baselineBps: Double = 0.0,
        val previousConns: Int = 0,
        val warmupUntilMs: Long = 0L,
        val holdUntilMs: Long = 0L,
        val holdDurationMs: Long = 4000L,
        val plateauCount: Int = 0
    )

    companion object {
        private const val USER_AGENT = "Mozilla/5.0 (Linux; Android 15) Duytai-Engine/8.0.1"
        private val SENSITIVE_HEADERS = setOf("cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token")

        /** RTT-aware AutoMax ramp with warmup guard and 2-window plateau confirmation. */
        fun stepAutoMax(
            currentConns: Int,
            cap: Int,
            nowMs: Long,
            bytes: Long,
            remainingBytes: Long,
            rttMs: Long,
            state: AutoMaxState
        ): Pair<Int, AutoMaxState> {
            if (cap < 2 || remainingBytes < 2L * 1024 * 1024) return currentConns.coerceIn(1, max(1, cap)) to state
            if (state.atMs == 0L) return currentConns to state.copy(atMs = nowMs, bytes = bytes)
            val dt = nowMs - state.atMs
            if (dt < 500L) return currentConns to state
            val rate = (bytes - state.bytes).toDouble() * 1000.0 / dt.toDouble()
            val updated = state.copy(atMs = nowMs, bytes = bytes)
            if (rate <= 0.0 || nowMs < updated.holdUntilMs || nowMs < updated.warmupUntilMs) {
                return currentConns to updated
            }
            if (updated.baselineBps > 0.0 && rate <= updated.baselineBps * 1.08) {
                val pCount = updated.plateauCount + 1
                if (pCount < 2) return currentConns to updated.copy(plateauCount = pCount)
                val rollback = updated.previousConns.coerceIn(1, cap)
                val holdMs = updated.holdDurationMs.coerceIn(4000L, 30_000L)
                return rollback to updated.copy(
                    baselineBps = 0.0,
                    plateauCount = 0,
                    holdUntilMs = nowMs + holdMs,
                    holdDurationMs = min(30_000L, holdMs * 2L)
                )
            }
            val count = currentConns.coerceIn(1, cap)
            if (count >= cap) {
                return cap to updated.copy(baselineBps = 0.0, plateauCount = 0, holdDurationMs = 4000L)
            }
            val strongScaling = updated.baselineBps > 0.0 && rate >= updated.baselineBps * 1.5 && count <= 32
            val nextRaw = when {
                strongScaling -> count * 3
                count < 32 -> count * 2
                else -> count + (count + 1) / 2
            }
            val next = min(cap, nextRaw)
            val warmupMs = (max(1L, rttMs) * 3L).coerceIn(1000L, 2500L)
            val nextHoldMs = if (updated.baselineBps > 0.0 && rate > updated.baselineBps * 1.08) 4000L else updated.holdDurationMs
            return next to updated.copy(
                baselineBps = rate,
                previousConns = count,
                plateauCount = 0,
                holdDurationMs = nextHoldMs,
                warmupUntilMs = if (next > count) nowMs + warmupMs else updated.warmupUntilMs
            )
        }

        /** Parity with Desktop CloudResolver.resolveSync for direct links across major cloud hosts. */
        fun resolveCloudDirectUrl(rawUrl: String): String {
            val u = rawUrl.trim()
            val gdrive = Regex("drive\\.google\\.com/file/d/([a-zA-Z0-9_-]+)").find(u)
            if (gdrive != null) {
                return "https://drive.usercontent.google.com/download?id=${gdrive.groupValues[1]}&export=download&confirm=t"
            }
            if (u.contains("dropbox.com/", ignoreCase = true)) {
                return when {
                    u.contains("dl=0") -> u.replace("dl=0", "dl=1")
                    !u.contains("dl=1") && !u.contains("raw=1") -> u + (if (u.contains("?")) "&" else "?") + "dl=1"
                    else -> u
                }
            }
            if (Regex("^https?://github\\.com/[^/]+/[^/]+/blob/", RegexOption.IGNORE_CASE).containsMatchIn(u)) {
                return u.replaceFirst("github.com/", "raw.githubusercontent.com/").replaceFirst("/blob/", "/")
            }
            if (Regex("^https?://gitlab\\.com/.+/-/blob/", RegexOption.IGNORE_CASE).containsMatchIn(u)) {
                return u.replaceFirst("/-/blob/", "/-/raw/")
            }
            if (Regex("^https?://huggingface\\.co/.+/blob/", RegexOption.IGNORE_CASE).containsMatchIn(u)) {
                return u.replaceFirst("/blob/", "/resolve/")
            }
            val pixeldrain = Regex("^https?://pixeldrain\\.com/u/([a-zA-Z0-9]+)", RegexOption.IGNORE_CASE).find(u)
            if (pixeldrain != null) {
                return "https://pixeldrain.com/api/file/${pixeldrain.groupValues[1]}?download"
            }
            if ((u.contains("1drv.ms/", ignoreCase = true) || u.contains("sharepoint.com/", ignoreCase = true)) &&
                !u.contains("download=1", ignoreCase = true)
            ) {
                return u + (if (u.contains("?")) "&" else "?") + "download=1"
            }
            return u
        }

        fun selectBestHlsVariant(masterText: String, baseUrl: String): String? {
            val lines = masterText.lines()
            var bestBw = -1L
            var bestUrl: String? = null
            for (i in lines.indices) {
                val line = lines[i].trim()
                if (!line.startsWith("#EXT-X-STREAM-INF:")) continue
                val bw = Regex("BANDWIDTH=(\\d+)", RegexOption.IGNORE_CASE).find(line)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
                for (j in i + 1 until lines.size) {
                    val next = lines[j].trim()
                    if (next.isEmpty()) continue
                    if (!next.startsWith("#") && bw >= bestBw) {
                        bestBw = bw
                        bestUrl = URL(URL(baseUrl), next).toString()
                    }
                    break
                }
            }
            return bestUrl
        }

        fun parseHlsMediaSegments(mediaText: String, baseUrl: String): List<String> {
            val out = mutableListOf<String>()
            val base = URL(baseUrl)
            for (raw in mediaText.lines()) {
                val line = raw.trim()
                if (line.isEmpty() || line.startsWith("#")) continue
                out.add(URL(base, line).toString())
            }
            return out
        }

        private fun guessName(url: String): String {
            return runCatching {
                val path = URL(url).path
                val seg = path.substringAfterLast('/')
                if (seg.isNotBlank()) seg else "download.bin"
            }.getOrDefault("download.bin")
        }
    }
}
