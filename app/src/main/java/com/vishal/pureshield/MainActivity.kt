package com.vishal.pureshield

import android.Manifest
import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat

class MainActivity : AppCompatActivity() {

    // Hardcoded Master Admin Password
    private val masterPassword = "Vishal@98#34#-12"

    private lateinit var dpm: DevicePolicyManager
    private lateinit var adminComponent: ComponentName

    private lateinit var statusPill: TextView
    private lateinit var setupContainer: LinearLayout
    private lateinit var lockContainer: LinearLayout
    private lateinit var btnVpn: Button
    private lateinit var btnAccessibility: Button
    private lateinit var btnAdmin: Button

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startPureVpn()
        } else {
            Toast.makeText(this, "VPN permission is required to block adult websites.", Toast.LENGTH_LONG).show()
        }
        refreshUI()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        dpm = getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        adminComponent = ComponentName(this, DeviceAdminReceiver::class.java)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 101)
            }
        }

        buildUI()
    }

    override fun onResume() {
        super.onResume()
        refreshUI()
    }

    private fun buildUI() {
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0D1117"))
            isFillViewport = true
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 64)
            gravity = Gravity.CENTER_HORIZONTAL
        }

        val title = TextView(this).apply {
            text = "PureShield"
            textSize = 28f
            setTextColor(Color.WHITE)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
        }

        val subtitle = TextView(this).apply {
            text = "Total Adult Content & DNS Firewall"
            textSize = 14f
            setTextColor(Color.parseColor("#8B949E"))
            gravity = Gravity.CENTER
            setPadding(0, 6, 0, 28)
        }

        statusPill = TextView(this).apply {
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(24, 18, 24, 18)
        }

        // Coverage Info Card
        val infoCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#161B22"))
            setPadding(32, 28, 32, 28)
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            params.setMargins(0, 28, 0, 28)
            layoutParams = params
        }

        val infoTitle = TextView(this).apply {
            text = "3-LAYER PROTECTION ENGINE"
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#58A6FF"))
            setPadding(0, 0, 0, 12)
        }

        val infoBody = TextView(this).apply {
            text = "• Layer 1: Local VPN + Adult-Blocking DNS (Blocks 300,000+ adult domains)\n" +
                   "• Layer 2: Dynamic Keyword & TLD Analyzer (.xxx, .porn, .adult)\n" +
                   "• Layer 3: Browser & Incognito Screen Shield + Anti-Tamper Lock"
            textSize = 13f
            setTextColor(Color.parseColor("#C9D1D9"))
            setLineSpacing(6f, 1f)
        }
        infoCard.addView(infoTitle)
        infoCard.addView(infoBody)

        // Setup Container (Visible when Unlocked)
        setupContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        btnVpn = createStyledButton("1. Enable DNS Blocker VPN", "#1F6FEB") {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                startPureVpn()
                refreshUI()
            }
        }

        btnAccessibility = createStyledButton("2. Enable Browser Screen Shield", "#1F6FEB") {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        btnAdmin = createStyledButton("3. Enable Uninstall Protection", "#1F6FEB") {
            val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminComponent)
                putExtra(
                    DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Prevents uninstalling PureShield without the Master Password."
                )
            }
            startActivity(intent)
        }

        val btnActivateLock = createStyledButton("🔒 4. Activate Strict Lock", "#DA3633") {
            if (!PureVpnService.isVpnActive) {
                Toast.makeText(this, "Please complete Step 1 (Enable VPN) first!", Toast.LENGTH_SHORT).show()
                return@createStyledButton
            }
            if (!isAccessibilityEnabled()) {
                Toast.makeText(this, "Please complete Step 2 (Browser Shield) first!", Toast.LENGTH_SHORT).show()
                return@createStyledButton
            }
            if (!dpm.isAdminActive(adminComponent)) {
                Toast.makeText(this, "Please complete Step 3 (Uninstall Protection) first!", Toast.LENGTH_SHORT).show()
                return@createStyledButton
            }
            setStrictLock(true)
            Toast.makeText(this, "Strict Lock Activated! All adult websites blocked.", Toast.LENGTH_LONG).show()
            refreshUI()
        }

        setupContainer.addView(btnVpn)
        setupContainer.addView(btnAccessibility)
        setupContainer.addView(btnAdmin)
        setupContainer.addView(btnActivateLock)

        // Lock Container (Visible when Strict Lock is Enforced)
        lockContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#161B22"))
            setPadding(32, 32, 32, 32)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }

        val lockHeader = TextView(this).apply {
            text = "ADMIN OVERRIDE REQUIRED"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#F85149"))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 12)
        }

        val lockDesc = TextView(this).apply {
            text = "PureShield is actively blocking all adult sites. Enter the Master Password to pause protection or uninstall."
            textSize = 13f
            setTextColor(Color.parseColor("#8B949E"))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 20)
        }

        val passwordInput = EditText(this).apply {
            hint = "Enter Master Password"
            setHintTextColor(Color.parseColor("#6E7681"))
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#0D1117"))
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setPadding(28, 24, 28, 24)
        }

        val btnUnlock = createStyledButton("🔓 Unlock PureShield", "#238636") {
            val entered = passwordInput.text.toString()
            if (entered == masterPassword) {
                passwordInput.setText("")
                setStrictLock(false)
                stopPureVpn()
                Toast.makeText(this, "PureShield Unlocked.", Toast.LENGTH_SHORT).show()
                refreshUI()
            } else {
                Toast.makeText(this, "Incorrect Master Password!", Toast.LENGTH_SHORT).show()
            }
        }

        lockContainer.addView(lockHeader)
        lockContainer.addView(lockDesc)
        lockContainer.addView(passwordInput)
        lockContainer.addView(btnUnlock)

        root.addView(title)
        root.addView(subtitle)
        root.addView(statusPill)
        root.addView(infoCard)
        root.addView(setupContainer)
        root.addView(lockContainer)

        scroll.addView(root)
        setContentView(scroll)
    }

    private fun createStyledButton(label: String, hexColor: String, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            textSize = 15f
            isAllCaps = false
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor(hexColor))
            setPadding(24, 28, 24, 28)
            val params = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
            params.setMargins(0, 14, 0, 14)
            layoutParams = params
            setOnClickListener { onClick() }
        }
    }

    private fun startPureVpn() {
        val intent = Intent(this, PureVpnService::class.java).apply {
            action = PureVpnService.ACTION_START
        }
        startForegroundService(intent)
    }

    private fun stopPureVpn() {
        val intent = Intent(this, PureVpnService::class.java).apply {
            action = PureVpnService.ACTION_STOP
        }
        startService(intent)
    }

    private fun isStrictLocked(): Boolean {
        return getSharedPreferences("PureShieldPrefs", Context.MODE_PRIVATE)
            .getBoolean("strict_lock", false)
    }

    private fun setStrictLock(locked: Boolean) {
        getSharedPreferences("PureShieldPrefs", Context.MODE_PRIVATE)
            .edit()
            .putBoolean("strict_lock", locked)
            .apply()
    }

    private fun isAccessibilityEnabled(): Boolean {
        val expectedComponent = ComponentName(this, PureAccessibilityService::class.java).flattenToString()
        val enabledServices = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return false
        val splitter = TextUtils.SimpleStringSplitter(':')
        splitter.setString(enabledServices)
        while (splitter.hasNext()) {
            if (splitter.next().equals(expectedComponent, ignoreCase = true)) {
                return true
            }
        }
        return false
    }

    private fun refreshUI() {
        val locked = isStrictLocked()
        val vpnOn = PureVpnService.isVpnActive
        val accOn = isAccessibilityEnabled()
        val adminOn = dpm.isAdminActive(adminComponent)

        btnVpn.text = if (vpnOn) "✓ 1. DNS Blocker VPN: ACTIVE" else "1. Enable DNS Blocker VPN"
        btnVpn.setBackgroundColor(Color.parseColor(if (vpnOn) "#238636" else "#1F6FEB"))

        btnAccessibility.text = if (accOn) "✓ 2. Browser Screen Shield: ACTIVE" else "2. Enable Browser Screen Shield"
        btnAccessibility.setBackgroundColor(Color.parseColor(if (accOn) "#238636" else "#1F6FEB"))

        btnAdmin.text = if (adminOn) "✓ 3. Uninstall Protection: ACTIVE" else "3. Enable Uninstall Protection"
        btnAdmin.setBackgroundColor(Color.parseColor(if (adminOn) "#238636" else "#1F6FEB"))

        if (locked) {
            statusPill.text = "● SHIELD ACTIVE — STRICT LOCK ENFORCED"
            statusPill.setTextColor(Color.parseColor("#FF7B72"))
            statusPill.setBackgroundColor(Color.parseColor("#3D1418"))
            setupContainer.visibility = View.GONE
            lockContainer.visibility = View.VISIBLE
        } else {
            statusPill.text = "● UNLOCKED — COMPLETE ALL 4 STEPS"
            statusPill.setTextColor(Color.parseColor("#3FB950"))
            statusPill.setBackgroundColor(Color.parseColor("#122D1B"))
            setupContainer.visibility = View.VISIBLE
            lockContainer.visibility = View.GONE
        }
    }
}
