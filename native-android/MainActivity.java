package com.hevertpereira.aegisai;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.webkit.WebView;

import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    private static final int VPN_REQUEST_CODE = 7402;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(AegisBackgroundPlugin.class);
        super.onCreate(savedInstanceState);
        injectVpnBridge();
    }

    private void injectVpnBridge() {
        try {
            WebView webView = getBridge().getWebView();
            AegisVpnBridge bridge = new AegisVpnBridge(this, new AegisVpnBridge.Callback() {
                @Override
                public void onRequestStart() {
                    runOnUiThread(() -> prepareAndStartVpn());
                }

                @Override
                public void onRequestStop() {
                    Intent intent = new Intent(MainActivity.this, AegisVpnService.class);
                    intent.setAction(AegisVpnService.ACTION_STOP);
                    startService(intent);
                }

                @Override
                public void onPolicyUpdated() {
                    if (AegisVpnService.isRunning(MainActivity.this)) {
                        Intent intent = new Intent(MainActivity.this, AegisVpnService.class);
                        intent.setAction(AegisVpnService.ACTION_UPDATE_POLICY);
                        startService(intent);
                    }
                }
            });
            webView.addJavascriptInterface(bridge, "AegisNativeVpn");
        } catch (Exception ignored) {
            // Interface web segue em modo simulacao se a ponte nao puder ser injetada.
        }
    }

    private void prepareAndStartVpn() {
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, VPN_REQUEST_CODE);
        } else {
            launchVpnService();
        }
    }

    private void launchVpnService() {
        Intent intent = new Intent(this, AegisVpnService.class);
        intent.setAction(AegisVpnService.ACTION_START);
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQUEST_CODE && resultCode == Activity.RESULT_OK) {
            launchVpnService();
        }
    }
}
