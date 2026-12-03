package com.vishal.pureshield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.Executors

class PureVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile
    private var isRunning = false
    private val executor = Executors.newCachedThreadPool()

    companion object {
        const val ACTION_START = "com.vishal.pureshield.START_VPN"
        const val ACTION_STOP = "com.vishal.pureshield.STOP_VPN"
        private const val CHANNEL_ID = "PureShieldVpnChannel"
        private const val NOTIFICATION_ID = 1001

        // Virtual DNS inside VPN tunnel & Upstream Family/Adult-Blocking DNS (CleanBrowsing)
        private const val VIRTUAL_DNS = "10.0.0.2"
        private const val UPSTREAM_ADULT_FILTER_DNS = "185.228.168.10"
        private const val UPSTREAM_FALLBACK_DNS = "1.1.1.3" // Cloudflare Malware + Adult Block

        @Volatile
        var isVpnActive = false
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }

        if (!isRunning) {
            startForeground(NOTIFICATION_ID, createNotification())
            startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        try {
            val builder = Builder()
                .setSession("PureShield Adult DNS Blocker")
                .addAddress("10.0.0.1", 32)
                .addDnsServer(VIRTUAL_DNS)
                .addRoute(VIRTUAL_DNS, 32)
                .setBlocking(true)

            // Exclude our own app from VPN loop
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }

            vpnInterface = builder.establish() ?: return
            isRunning = true
            isVpnActive = true

            executor.execute {
                runDnsTunnelLoop()
            }
        } catch (e: Exception) {
            e.printStackTrace()
            stopVpn()
        }
    }

    private fun runDnsTunnelLoop() {
        val fd = vpnInterface?.fileDescriptor ?: return
        val inputStream = FileInputStream(fd)
        val outputStream = FileOutputStream(fd)
        val packet = ByteArray(32767)

        while (isRunning) {
            try {
                val length = inputStream.read(packet)
                if (length > 0) {
                    val rawCopy = packet.copyOf(length)
                    executor.execute {
                        handleIpPacket(rawCopy, outputStream)
                    }
                }
            } catch (e: Exception) {
                if (isRunning) e.printStackTrace()
                break
            }
        }
    }

    private fun handleIpPacket(packet: ByteArray, outputStream: FileOutputStream) {
        if (packet.size < 28) return
        val version = (packet[0].toInt() shr 4) and 0xF
        if (version != 4) return

        val ipHeaderLen = (packet[0].toInt() and 0x0F) * 4
        val protocol = packet[9].toInt() and 0xFF
        // Only handle UDP (17)
        if (protocol != 17 || packet.size < ipHeaderLen + 8) return

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val srcPort = ((packet[ipHeaderLen].toInt() and 0xFF) shl 8) or (packet[ipHeaderLen + 1].toInt() and 0xFF)
        val dstPort = ((packet[ipHeaderLen + 2].toInt() and 0xFF) shl 8) or (packet[ipHeaderLen + 3].toInt() and 0xFF)

        // Only handle DNS port 53
        if (dstPort != 53) return

        val dnsOffset = ipHeaderLen + 8
        val dnsPayload = packet.copyOfRange(dnsOffset, packet.size)
        val queriedDomain = extractDomainName(dnsPayload)

        val dnsResponse: ByteArray = if (queriedDomain != null && AdultBlockEngine.isAdultDomain(queriedDomain)) {
            buildNxDomainResponse(dnsPayload)
        } else {
            forwardDnsQuery(dnsPayload) ?: buildNxDomainResponse(dnsPayload)
        }

        val responseIpPacket = buildIpv4UdpPacket(
            srcIp = dstIp,
            dstIp = srcIp,
            srcPort = dstPort,
            dstPort = srcPort,
            payload = dnsResponse
        )

        synchronized(outputStream) {
            try {
                outputStream.write(responseIpPacket)
            } catch (_: Exception) {
            }
        }
    }

    private fun extractDomainName(dns: ByteArray): String? {
        if (dns.size < 13) return null
        val sb = StringBuilder()
        var pos = 12
        while (pos < dns.size) {
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) break
            if (pos + 1 + len > dns.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 1..len) {
                sb.append((dns[pos + i].toInt() and 0xFF).toChar())
            }
            pos += len + 1
        }
        return sb.toString()
    }

    private fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            // Standard query response, recursion available, RCODE = 3 (NXDOMAIN - site does not exist)
            resp[2] = (resp[2].toInt() or 0x80).toByte()
            resp[3] = ((resp[3].toInt() and 0xF0) or 0x03).toByte()
        }
        return resp
    }

    private fun forwardDnsQuery(query: ByteArray): ByteArray? {
        val servers = listOf(UPSTREAM_ADULT_FILTER_DNS, UPSTREAM_FALLBACK_DNS)
        for (serverIp in servers) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                protect(socket) // Crucial: prevent socket traffic from looping back into VPN
                socket.soTimeout = 2500
                val address = InetAddress.getByName(serverIp)
                val outPacket = DatagramPacket(query, query.size, address, 53)
                socket.send(outPacket)

                val buf = ByteArray(4096)
                val inPacket = DatagramPacket(buf, buf.size)
                socket.receive(inPacket)
                return buf.copyOf(inPacket.length)
            } catch (_: Exception) {
            } finally {
                socket?.close()
            }
        }
        return null
    }

    private fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val buffer = ByteBuffer.allocate(totalLength)

        // IPv4 Header
        buffer.put(0x45.toByte()) // Version 4, Header length 5 (20 bytes)
        buffer.put(0x00.toByte()) // TOS
        buffer.putShort(totalLength.toShort())
        buffer.putShort(0x0000.toShort()) // Identification
        buffer.putShort(0x4000.toShort()) // Don't Fragment
        buffer.put(64.toByte()) // TTL
        buffer.put(17.toByte()) // Protocol UDP
        buffer.putShort(0x0000.toShort()) // Header checksum placeholder
        buffer.put(srcIp)
        buffer.put(dstIp)

        // Compute IPv4 Header Checksum
        val raw = buffer.array()
        val ipChecksum = calculateChecksum(raw, 0, 20)
        buffer.putShort(10, ipChecksum.toShort())

        // UDP Header
        buffer.putShort(srcPort.toShort())
        buffer.putShort(dstPort.toShort())
        buffer.putShort(udpLength.toShort())
        buffer.putShort(0x0000.toShort()) // UDP checksum optional in IPv4
        buffer.put(payload)

        return buffer.array()
    }

    private fun calculateChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        while (i < offset + length) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum shr 16) > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun stopVpn() {
        isRunning = false
        isVpnActive = false
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun createNotification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "PureShield Protection",
                NotificationManager.IMPORTANCE_LOW
            )
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }

        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("PureShield Active")
            .setContentText("All adult websites & domains are blocked across all browsers.")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }
}
