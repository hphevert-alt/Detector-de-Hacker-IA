package com.hevertpereira.aegisai;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * AEGIS AI - VPN local de filtragem DNS.
 *
 * Cria um tunel local (sem servidor externo) que captura apenas as consultas
 * DNS (UDP/53) do aparelho, respondendo NXDOMAIN para dominios bloqueados na
 * politica e encaminhando as demais ao resolvedor configurado (padrao
 * 1.1.1.2). O restante do trafego nao passa pelo tunel.
 */
public class AegisVpnService extends VpnService {
    public static final String ACTION_START = "com.hevertpereira.aegisai.vpn.START";
    public static final String ACTION_STOP = "com.hevertpereira.aegisai.vpn.STOP";
    public static final String ACTION_UPDATE_POLICY = "com.hevertpereira.aegisai.vpn.UPDATE_POLICY";
    public static final String POLICY_FILENAME = "aegis-policy.json";

    private static final String TAG = "AegisVpn";
    private static final String VIRTUAL_ADDRESS = "10.66.0.1";
    private static final String VIRTUAL_DNS = "10.66.0.2";
    private static final String CHANNEL_ID = "aegis_vpn_channel";
    private static final int NOTIFICATION_ID = 1042;
    private static final String PREFS = "aegis_vpn_prefs";
    private static final String KEY_RUNNING = "running";
    private static final String KEY_BLOCKED_COUNT = "blockedCount";
    private static final String KEY_TOTAL_COUNT = "totalCount";

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong blockedCount = new AtomicLong(0);
    private final AtomicLong totalCount = new AtomicLong(0);
    private ParcelFileDescriptor tun;
    private Thread worker;
    private ExecutorService forwardPool;
    private final Object writeLock = new Object();
    private FileOutputStream tunOut;

    private volatile Set<String> blockedDomains = new HashSet<>();
    private volatile Set<String> allowedDomains = new HashSet<>();
    private volatile String upstreamDns = "1.1.1.2";

    public static boolean isRunning(android.content.Context ctx) {
        return ctx.getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(KEY_RUNNING, false);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        loadPolicy();
        if (ACTION_UPDATE_POLICY.equals(action) && running.get()) {
            updateNotification();
            return START_STICKY;
        }
        startForegroundWithType();
        if (!running.get()) {
            startTunnel();
        } else {
            updateNotification();
        }
        return START_STICKY;
    }

    private void startForegroundWithType() {
        Notification n = buildNotification();
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(NOTIFICATION_ID, n);
            }
        } catch (Exception e) {
            Log.w(TAG, "startForeground falhou: " + e.getMessage());
        }
    }

    private void updateNotification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) nm.notify(NOTIFICATION_ID, buildNotification());
    }

    private void startTunnel() {
        Builder builder = new Builder()
                .setSession("AEGIS AI Vigilante DNS")
                .addAddress(VIRTUAL_ADDRESS, 32)
                .addDnsServer(VIRTUAL_DNS)
                .addRoute(VIRTUAL_DNS, 32)
                .setMtu(1400)
                .setBlocking(true);
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception e) {
            Log.w(TAG, "Nao foi possivel excluir o proprio app da VPN: " + e.getMessage());
        }
        ParcelFileDescriptor established = builder.establish();
        if (established == null) {
            Log.e(TAG, "Falha ao estabelecer interface TUN");
            setRunningPref(false);
            stopSelf();
            return;
        }
        tun = established;
        tunOut = new FileOutputStream(tun.getFileDescriptor());
        forwardPool = Executors.newFixedThreadPool(8);
        running.set(true);
        setRunningPref(true);
        worker = new Thread(this::packetLoop, "AegisDnsLoop");
        worker.setDaemon(true);
        worker.start();
        updateNotification();
    }

    private void stopTunnel() {
        running.set(false);
        setRunningPref(false);
        if (forwardPool != null) forwardPool.shutdownNow();
        forwardPool = null;
        try { if (tun != null) tun.close(); } catch (Exception ignored) {}
        tun = null;
        tunOut = null;
        worker = null;
    }

    private void setRunningPref(boolean value) {
        SharedPreferences.Editor ed = getSharedPreferences(PREFS, MODE_PRIVATE).edit();
        ed.putBoolean(KEY_RUNNING, value);
        ed.putLong(KEY_BLOCKED_COUNT, blockedCount.get());
        ed.putLong(KEY_TOTAL_COUNT, totalCount.get());
        ed.apply();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        stopSelf();
        super.onRevoke();
    }

    // ---------- Politica ----------

    private void loadPolicy() {
        File file = new File(getFilesDir(), POLICY_FILENAME);
        if (!file.exists()) return;
        try {
            String json = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            JSONObject root = new JSONObject(json);
            JSONObject settings = root.optJSONObject("settings");
            if (settings != null) {
                String dns = settings.optString("dnsIp", "1.1.1.2").trim();
                if (dns.matches("\\d{1,3}(\\.\\d{1,3}){3}")) upstreamDns = dns;
            }
            Set<String> blocked = new HashSet<>();
            Set<String> allowed = new HashSet<>();
            JSONArray rules = root.optJSONArray("rules");
            if (rules != null) {
                for (int i = 0; i < rules.length(); i++) {
                    JSONObject r = rules.optJSONObject(i);
                    if (r == null || !r.optBoolean("enabled", true)) continue;
                    String domain = normalize(r.optString("domain", ""));
                    if (domain.isEmpty()) continue;
                    if ("allow".equals(r.optString("type"))) allowed.add(domain);
                    else if ("block".equals(r.optString("type"))) blocked.add(domain);
                }
            }
            blocked.removeAll(allowed);
            blockedDomains = blocked;
            allowedDomains = allowed;
            Log.i(TAG, "Politica carregada: " + blocked.size() + " bloqueados, "
                    + allowed.size() + " permitidos, DNS " + upstreamDns);
        } catch (Exception e) {
            Log.e(TAG, "Erro ao ler politica: " + e.getMessage());
        }
    }

    static String normalize(String domain) {
        String d = domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
        if (d.startsWith("*.")) d = d.substring(2);
        if (d.endsWith(".")) d = d.substring(0, d.length() - 1);
        return d;
    }

    private boolean matches(String qname, Set<String> set) {
        String d = qname;
        while (!d.isEmpty()) {
            if (set.contains(d)) return true;
            int dot = d.indexOf('.');
            if (dot < 0) break;
            d = d.substring(dot + 1);
        }
        return false;
    }

    // ---------- Loop de pacotes ----------

    private void packetLoop() {
        FileInputStream in = new FileInputStream(tun.getFileDescriptor());
        byte[] buffer = new byte[32767];
        try {
            while (running.get()) {
                int length = in.read(buffer);
                if (length <= 0) continue;
                byte[] packet = new byte[length];
                System.arraycopy(buffer, 0, packet, 0, length);
                ParsedDns parsed = parseDns(packet);
                if (parsed == null) continue;
                String qname = normalize(parsed.qname);
                totalCount.incrementAndGet();
                boolean allowed = matches(qname, allowedDomains);
                boolean blocked = !allowed && matches(qname, blockedDomains);
                if (blocked) {
                    blockedCount.incrementAndGet();
                    byte[] reply = buildNxDomainReply(packet, parsed);
                    if (reply != null) writeTun(reply);
                    if (blockedCount.get() % 25 == 0) {
                        setRunningPref(true);
                        updateNotification();
                    }
                } else {
                    byte[] payload = new byte[parsed.dnsLength];
                    System.arraycopy(packet, parsed.dnsOffset, payload, 0, parsed.dnsLength);
                    ExecutorService pool = forwardPool;
                    if (pool != null && !pool.isShutdown()) {
                        pool.execute(() -> {
                            byte[] upstream = forward(payload);
                            if (upstream != null && running.get()) {
                                byte[] reply = wrapReply(packet, parsed.udpOffset, upstream);
                                if (reply != null) writeTun(reply);
                            }
                        });
                    }
                }
            }
        } catch (Exception e) {
            if (running.get()) Log.e(TAG, "Loop encerrado: " + e.getMessage());
        }
    }

    private void writeTun(byte[] data) {
        synchronized (writeLock) {
            try {
                if (tunOut != null) tunOut.write(data);
            } catch (Exception e) {
                Log.w(TAG, "Erro ao escrever no TUN: " + e.getMessage());
            }
        }
    }

    private byte[] forward(byte[] dnsPayload) {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            protect(socket);
            socket.setSoTimeout(3000);
            InetAddress address = InetAddress.getByName(upstreamDns);
            socket.send(new DatagramPacket(dnsPayload, dnsPayload.length, address, 53));
            byte[] buf = new byte[4096];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            socket.receive(resp);
            byte[] out = new byte[resp.getLength()];
            System.arraycopy(buf, 0, out, 0, resp.getLength());
            return out;
        } catch (Exception e) {
            return null;
        } finally {
            if (socket != null) socket.close();
        }
    }

    // ---------- Parsing / montagem de pacotes ----------

    private static class ParsedDns {
        String qname;
        int udpOffset;
        int dnsOffset;
        int dnsLength;
    }

    private ParsedDns parseDns(byte[] packet) {
        if (packet.length < 28) return null;
        int version = (packet[0] >> 4) & 0x0F;
        if (version != 4) return null;
        int ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || packet.length < ihl + 8) return null;
        if ((packet[9] & 0xFF) != 17) return null; // UDP
        int dstPort = ((packet[ihl + 2] & 0xFF) << 8) | (packet[ihl + 3] & 0xFF);
        if (dstPort != 53) return null;
        int udpLength = ((packet[ihl + 4] & 0xFF) << 8) | (packet[ihl + 5] & 0xFF);
        int dnsOffset = ihl + 8;
        int dnsLength = udpLength - 8;
        if (dnsLength < 12 || dnsOffset + dnsLength > packet.length) return null;
        String qname = extractQname(packet, dnsOffset, dnsOffset + dnsLength);
        if (qname == null) return null;
        ParsedDns p = new ParsedDns();
        p.qname = qname;
        p.udpOffset = ihl;
        p.dnsOffset = dnsOffset;
        p.dnsLength = dnsLength;
        return p;
    }

    private String extractQname(byte[] buf, int start, int end) {
        int pos = start + 12;
        StringBuilder sb = new StringBuilder();
        int jumps = 0;
        while (pos < end) {
            int len = buf[pos] & 0xFF;
            if (len == 0) return sb.length() > 0 ? sb.toString() : null;
            if ((len & 0xC0) == 0xC0) {
                if (pos + 1 >= end || ++jumps > 5) return null;
                int ptr = ((len & 0x3F) << 8) | (buf[pos + 1] & 0xFF);
                pos = start + ptr;
                continue;
            }
            pos++;
            if (pos + len > end) return null;
            if (sb.length() > 0) sb.append('.');
            sb.append(new String(buf, pos, len, StandardCharsets.US_ASCII));
            pos += len;
        }
        return null;
    }

    private byte[] buildNxDomainReply(byte[] packet, ParsedDns parsed) {
        byte[] dns = new byte[parsed.dnsLength];
        System.arraycopy(packet, parsed.dnsOffset, dns, 0, parsed.dnsLength);
        dns[2] = (byte) 0x85; // QR=1, AA=1, RD=1
        dns[3] = (byte) 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        // Zera contadores de respostas/autoridade/adicionais
        dns[6] = 0; dns[7] = 0;
        dns[8] = 0; dns[9] = 0;
        dns[10] = 0; dns[11] = 0;
        return wrapReply(packet, parsed.udpOffset, dns);
    }

    private byte[] wrapReply(byte[] request, int udpOffset, byte[] payload) {
        int totalLen = udpOffset + 8 + payload.length;
        byte[] out = new byte[totalLen];
        System.arraycopy(request, 0, out, 0, udpOffset);
        // Troca IPs origem/destino
        System.arraycopy(request, 16, out, 12, 4);
        System.arraycopy(request, 12, out, 16, 4);
        out[2] = (byte) ((totalLen >> 8) & 0xFF);
        out[3] = (byte) (totalLen & 0xFF);
        out[8] = 64; // TTL
        // Portas UDP invertidas
        out[udpOffset] = request[udpOffset + 2];
        out[udpOffset + 1] = request[udpOffset + 3];
        out[udpOffset + 2] = request[udpOffset];
        out[udpOffset + 3] = request[udpOffset + 1];
        int udpLen = 8 + payload.length;
        out[udpOffset + 4] = (byte) ((udpLen >> 8) & 0xFF);
        out[udpOffset + 5] = (byte) (udpLen & 0xFF);
        out[udpOffset + 6] = 0;
        out[udpOffset + 7] = 0; // checksum UDP 0 (valido em IPv4)
        System.arraycopy(payload, 0, out, udpOffset + 8, payload.length);
        out[10] = 0;
        out[11] = 0;
        int checksum = ipv4Checksum(out, udpOffset);
        out[10] = (byte) ((checksum >> 8) & 0xFF);
        out[11] = (byte) (checksum & 0xFF);
        return out;
    }

    private int ipv4Checksum(byte[] header, int length) {
        long sum = 0;
        int i = 0;
        while (i < length - 1) {
            sum += ((header[i] & 0xFF) << 8) | (header[i + 1] & 0xFF);
            i += 2;
        }
        if (i < length) sum += (header[i] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum) & 0xFFFF;
    }

    private Notification buildNotification() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "AEGIS AI Vigilancia DNS", NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(channel);
        }
        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setContentTitle("AEGIS AI - Escudo DNS ativo")
                .setContentText(blockedDomains.size() + " dominios bloqueados - "
                        + blockedCount.get() + " consultas barradas")
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setOngoing(true)
                .build();
    }
}
