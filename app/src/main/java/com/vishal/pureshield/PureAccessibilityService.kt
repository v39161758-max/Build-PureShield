package com.vishal.pureshield

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

class PureAccessibilityService : AccessibilityService() {

    private var lastBackTime = 0L

    private val browserPackages = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.brave.browser",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "org.mozilla.focus",
        "com.heytap.browser",
        "com.coloros.browser",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.duckduckgo.mobile.android",
        "com.sec.android.app.sbrowser",
        "com.UCMobile.intl",
        "com.google.android.googlequicksearchbox"
    )

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val pkg = event?.packageName?.toString() ?: return

        val prefs = getSharedPreferences("PureShieldPrefs", Context.MODE_PRIVATE)
        val isStrictLocked = prefs.getBoolean("strict_lock", false)
        if (!isStrictLocked) return

        // Auto-revive VPN if system killed it while Strict Lock is ON
        if (!PureVpnService.isVpnActive) {
            try {
                val vpnIntent = Intent(this, PureVpnService::class.java).apply {
                    action = PureVpnService.ACTION_START
                }
                startForegroundService(vpnIntent)
            } catch (_: Exception) {
            }
        }

        // 1. Anti-Tamper Lock on Android Settings (blocks disabling VPN, DNS, Accessibility, or Uninstall)
        if (pkg == "com.android.settings" || pkg == "com.oplus.safecenter" || pkg == "com.coloros.safecenter") {
            val root = rootInActiveWindow ?: return
            if (isTamperingWithSecurity(root)) {
                triggerBack()
            }
            return
        }

        // 2. Scan Browsers & Search Apps (even in Incognito or Secure DNS mode)
        if (pkg in browserPackages) {
            val root = rootInActiveWindow ?: return
            if (scanBrowserForAdultContent(root, 0)) {
                triggerBack()
            }
        }
    }

    private fun triggerBack() {
        val now = System.currentTimeMillis()
        if (now - lastBackTime > 300) {
            lastBackTime = now
            performGlobalAction(GLOBAL_ACTION_BACK)
        }
    }

    private fun isTamperingWithSecurity(node: AccessibilityNodeInfo?): Boolean {
        val protectedLabels = listOf(
            "PureShield",
            "PureAccessibilityService",
            "Device admin apps",
            "Private DNS",
            "Always-on VPN"
        )
        return containsAnyKeyword(node, protectedLabels, 0)
    }

    private fun scanBrowserForAdultContent(node: AccessibilityNodeInfo?, depth: Int): Boolean {
        if (node == null || depth > 14) return false

        val text = node.text?.toString()
        if (!text.isNullOrBlank() && AdultBlockEngine.containsAdultContent(text)) {
            return true
        }

        val desc = node.contentDescription?.toString()
        if (!desc.isNullOrBlank() && AdultBlockEngine.containsAdultContent(desc)) {
            return true
        }

        for (i in 0 until node.childCount) {
            if (scanBrowserForAdultContent(node.getChild(i), depth + 1)) {
                return true
            }
        }
        return false
    }

    private fun containsAnyKeyword(node: AccessibilityNodeInfo?, keywords: List<String>, depth: Int): Boolean {
        if (node == null || depth > 12) return false
        val txt = node.text?.toString() ?: node.contentDescription?.toString()
        if (txt != null && keywords.any { txt.contains(it, ignoreCase = true) }) {
            return true
        }
        for (i in 0 until node.childCount) {
            if (containsAnyKeyword(node.getChild(i), keywords, depth + 1)) {
                return true
            }
        }
        return false
    }

    override fun onInterrupt() {}
}
