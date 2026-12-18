package com.hevertpereira.aegisai;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.webkit.WebView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.core.content.ContextCompat;

import com.getcapacitor.BridgeActivity;

import java.io.File;

public class MainActivity extends BridgeActivity {

    private File pendingPolicyFile;
    private AegisVpnBridge vpnBridge;
    private boolean lastReportedRunning = false;

    private final ActivityResultLauncher<Intent> vpnPermissionLauncher =
        registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
            if (result.getResultCode() == Activity.RESULT_OK) {
                File file = pendingPolicyFile != null
                    ? pendingPolicyFile
                    : new File(getFilesDir(), AegisVpnBridge.POLICY_FILENAME);
                launchAegisVpnService(file, AegisVpnService.ACTION_START);
            } else {
                lastReportedRunning = false;
                notifyWebVpnState(false, true, false);
            }
        });

    private final ActivityResultLauncher<String> notificationPermissionLauncher =
        registerForActivityResult(new ActivityResultContracts.RequestPermission(), ignored -> {});

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(AegisBackgroundPlugin.class);
        super.onCreate(savedInstanceState);

        vpnBridge = new AegisVpnBridge(
            getApplicationContext(),
            policyFile -> runOnUiThread(() -> prepareAndStartVpn(policyFile)),
            policyFile -> runOnUiThread(() -> reloadAegisVpnPolicy(policyFile)),
            () -> runOnUiThread(this::stopAegisVpnService),
            AegisVpnService::isServiceRunning
        );

        if (getBridge() != null) {
            WebView webView = getBridge().getWebView();
            if (webView != null) {
                webView.addJavascriptInterface(vpnBridge, "AegisNativeVpn");
            }
        }

        AegisVpnService.setStateListener((running, stoppedExternally) -> {
            lastReportedRunning = running;
            notifyWebVpnState(running, false, stoppedExternally);
        });

        requestNotificationPermissionIfNeeded();
    }

    @Override
    public void onResume() {
        super.onResume();
        boolean runningNow = AegisVpnService.isServiceRunning();
        if (runningNow != lastReportedRunning) {
            boolean stoppedExternally = lastReportedRunning && !runningNow;
            lastReportedRunning = runningNow;
            notifyWebVpnState(runningNow, false, stoppedExternally);
        }
    }

    @Override
    public void onDestroy() {
        AegisVpnService.setStateListener(null);
        super.onDestroy();
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            boolean granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED;
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS);
            }
        }
    }

    private void prepareAndStartVpn(File policyFile) {
        pendingPolicyFile = policyFile;
        if (AegisVpnService.isServiceRunning()) {
            launchAegisVpnService(policyFile, AegisVpnService.ACTION_RELOAD);
            return;
        }
        Intent prepIntent = VpnService.prepare(this);
        if (prepIntent != null) {
            vpnPermissionLauncher.launch(prepIntent);
        } else {
            launchAegisVpnService(policyFile, AegisVpnService.ACTION_START);
        }
    }

    private void reloadAegisVpnPolicy(File policyFile) {
        pendingPolicyFile = policyFile;
        if (AegisVpnService.isServiceRunning()) {
            launchAegisVpnService(policyFile, AegisVpnService.ACTION_RELOAD);
        }
    }

    private void launchAegisVpnService(File policyFile, String action) {
        Intent intent = new Intent(this, AegisVpnService.class);
        intent.setAction(action);
        if (policyFile != null) {
            intent.putExtra(AegisVpnService.EXTRA_POLICY_PATH, policyFile.getAbsolutePath());
        }
        ContextCompat.startForegroundService(this, intent);
    }

    private void stopAegisVpnService() {
        Intent intent = new Intent(this, AegisVpnService.class);
        intent.setAction(AegisVpnService.ACTION_STOP);
        startService(intent);
        lastReportedRunning = false;
        notifyWebVpnState(false, false, false);
    }

    private void notifyWebVpnState(boolean running, boolean permissionDenied, boolean stoppedExternally) {
        if (getBridge() == null) return;
        WebView webView = getBridge().getWebView();
        if (webView == null) return;

        final String script =
            "window.dispatchEvent(new CustomEvent('aegis:native-vpn-state', {"
                + " detail: { running: " + running
                + ", permissionDenied: " + permissionDenied
                + ", stoppedExternally: " + stoppedExternally
                + " }"
                + " }));";

        webView.post(() -> webView.evaluateJavascript(script, null));
    }
}
