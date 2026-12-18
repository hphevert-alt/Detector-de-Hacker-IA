package com.hevertpereira.aegisai;

import android.content.Context;
import android.webkit.JavascriptInterface;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

public class AegisVpnBridge {

    public interface PolicyCallback {
        void accept(File policyFile);
    }

    public interface StopCallback {
        void run();
    }

    public interface RunningProvider {
        boolean isRunning();
    }

    public static final String POLICY_FILENAME = "aegis-policy.json";

    private final Context context;
    private final PolicyCallback onRequestStartVpn;
    private final PolicyCallback onRequestReloadPolicy;
    private final StopCallback onRequestStopVpn;
    private final RunningProvider isVpnRunningProvider;

    public AegisVpnBridge(
        Context context,
        PolicyCallback onRequestStartVpn,
        PolicyCallback onRequestReloadPolicy,
        StopCallback onRequestStopVpn,
        RunningProvider isVpnRunningProvider
    ) {
        this.context = context.getApplicationContext();
        this.onRequestStartVpn = onRequestStartVpn;
        this.onRequestReloadPolicy = onRequestReloadPolicy;
        this.onRequestStopVpn = onRequestStopVpn;
        this.isVpnRunningProvider = isVpnRunningProvider;
    }

    private File getPolicyFile() {
        return new File(context.getFilesDir(), POLICY_FILENAME);
    }

    private File writeValidatedPolicy(String policyJson) throws Exception {
        if (policyJson == null || policyJson.trim().isEmpty()) {
            throw new IllegalArgumentException("JSON de politica vazio.");
        }
        JSONObject parsed = new JSONObject(policyJson);
        if (!parsed.has("rules")) {
            throw new IllegalArgumentException("JSON invalido: campo 'rules' ausente.");
        }
        File targetFile = getPolicyFile();
        try (FileOutputStream fos = new FileOutputStream(targetFile)) {
            fos.write(policyJson.getBytes(StandardCharsets.UTF_8));
            fos.flush();
        }
        return targetFile;
    }

    private static String escapeJson(String raw) {
        if (raw == null) return "Erro desconhecido";
        return raw
            .replace("\\", "\\\\")
            .replace("\"", "'")
            .replace("\r", " ")
            .replace("\n", " ");
    }

    @JavascriptInterface
    public String startVpnWithPolicy(String policyJson) {
        try {
            File targetFile = writeValidatedPolicy(policyJson);
            if (onRequestStartVpn != null) {
                onRequestStartVpn.accept(targetFile);
            }
            boolean alreadyRunning = isVpnRunningProvider != null && isVpnRunningProvider.isRunning();
            return "{\"ok\":true,\"pendingPermission\":" + (!alreadyRunning) + "}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + escapeJson(e.getMessage()) + "\"}";
        }
    }

    @JavascriptInterface
    public String updatePolicyJson(String policyJson) {
        try {
            File targetFile = writeValidatedPolicy(policyJson);
            if (isVpnRunningProvider != null && isVpnRunningProvider.isRunning() && onRequestReloadPolicy != null) {
                onRequestReloadPolicy.accept(targetFile);
            }
            return "{\"ok\":true,\"updated\":true}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + escapeJson(e.getMessage()) + "\"}";
        }
    }

    @JavascriptInterface
    public String stopVpn() {
        try {
            if (onRequestStopVpn != null) {
                onRequestStopVpn.run();
            }
            return "{\"ok\":true,\"running\":false}";
        } catch (Exception e) {
            return "{\"ok\":false,\"error\":\"" + escapeJson(e.getMessage()) + "\"}";
        }
    }

    @JavascriptInterface
    public String getVpnStatus() {
        File file = getPolicyFile();
        boolean running = isVpnRunningProvider != null && isVpnRunningProvider.isRunning();
        return "{\"running\":" + running + ",\"hasPolicyFile\":" + file.exists() + "}";
    }
}
