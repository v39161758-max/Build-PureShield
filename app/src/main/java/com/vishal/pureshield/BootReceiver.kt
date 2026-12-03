package com.vishal.pureshield

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == "android.intent.action.QUICKBOOT_POWERON") {
            val prefs = context.getSharedPreferences("PureShieldPrefs", Context.MODE_PRIVATE)
            val isLocked = prefs.getBoolean("strict_lock", false)
            if (isLocked && VpnService.prepare(context) == null) {
                val vpnIntent = Intent(context, PureVpnService::class.java).apply {
                    this.action = PureVpnService.ACTION_START
                }
                context.startForegroundService(vpnIntent)
            }
        }
    }
}
