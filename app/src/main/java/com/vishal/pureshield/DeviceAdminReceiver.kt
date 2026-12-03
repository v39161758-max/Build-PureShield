package com.vishal.pureshield

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent

class DeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        return "PureShield strict protection is enforced. Enter Master Password inside the app first."
    }
}
