package com.hevertpereira.aegisai;

import android.content.Context;
import android.webkit.JavascriptInterface;

import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Ponte JavaScript exposta a interface web como window.AegisNativeVpn.
 * Salva a politica JSON no armazenamento privado e pede ao MainActivity
 * para iniciar/parar o AegisVpnService (fluxo de permissao de VPN).
 */
public class AegisVpnBridge {
    public interface Callback {
        void onRequestStart();
        void onRequestStop();
        void onPolicyUpdated();
    }

    private final Context context;
    private final Callback callback;

    public AegisVpnBridge(Context context, Callback callback) {
        this.context = context.getApplicationContext();
        this.callback = callback;
    }

    private File policyFile() {
        return new File(context.getFilesDir(), AegisVpnService.POLICY_FILENAME);
    }

    @JavascriptInterface
    public String startVpnWithPolicy(String policyJson) {
        try {
            JSONObject parsed = new JSONObject(policyJson);
            if (!parsed.has("rules")) {
                return "{\"ok\":false,\"error\":\"JSON invalido: campo 'rules' ausente.\"}";
            }
            Files.write(policyFile().toPath(), policyJson.getBytes(StandardCharsets.UTF_8));
            callback.onRequestStart();
            return "{\"ok\":true,\"pendingPermission\":true}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + safe(e.getMessage()) + "\"}";
        }
    }

    @JavascriptInterface
    public String updatePolicyJson(String policyJson) {
        try {
            JSONObject parsed = new JSONObject(policyJson);
            if (!parsed.has("rules")) {
                return "{\"ok\":false,\"error\":\"JSON invalido: campo 'rules' ausente.\"}";
            }
            Files.write(policyFile().toPath(), policyJson.getBytes(StandardCharsets.UTF_8));
            callback.onPolicyUpdated();
            return "{\"ok\":true,\"updated\":true}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + safe(e.getMessage()) + "\"}";
        }
    }

    @JavascriptInterface
    public String stopVpn() {
        callback.onRequestStop();
        return "{\"ok\":true,\"running\":false}";
    }

    @JavascriptInterface
    public String getVpnStatus() {
        boolean running = AegisVpnService.isRunning(context);
        return "{\"running\":" + running + ",\"hasPolicyFile\":" + policyFile().exists() + "}";
    }

    private String safe(String msg) {
        return msg == null ? "erro" : msg.replace("\"", "'").replace("\\", "/");
    }
}
