package com.hevertpereira.aegisai;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import androidx.core.app.NotificationCompat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

public class AegisVpnService extends VpnService {

    public interface StateListener {
        void onVpnStateChanged(boolean running, boolean stoppedExternally);
    }

    public static final String ACTION_START = "com.hevertpereira.aegisai.vpn.START";
    public static final String ACTION_RELOAD = "com.hevertpereira.aegisai.vpn.RELOAD";
    public static final String ACTION_STOP = "com.hevertpereira.aegisai.vpn.STOP";
    public static final String EXTRA_POLICY_PATH = "extra_policy_path";
    public static final String EXTRA_POLICY_JSON = "extra_policy_json";

    private static final String TAG = "AegisVpnService";
    private static final String VIRTUAL_TUN_IP = "10.66.0.1";
    private static final String VIRTUAL_DNS_IP = "10.66.0.2";
    private static final String DEFAULT_UPSTREAM_DNS = "1.1.1.2";
    private static final String CHANNEL_ID = "aegis_dns_vpn_channel";
    private static final int NOTIFICATION_ID = 1042;
    private static final Pattern IPV4_PATTERN = Pattern.compile(
        "^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$"
    );

    private static final AtomicBoolean SERVICE_RUNNING = new AtomicBoolean(false);
    private static volatile StateListener stateListener;

    private final AtomicBoolean tunnelRunning = new AtomicBoolean(false);
    private final AtomicLong blockedQueriesCount = new AtomicLong(0L);
    private final AtomicLong lastNotificationUpdateMs = new AtomicLong(0L);
    private final Object tunWriteLock = new Object();

    private volatile PolicySnapshot currentPolicy = new PolicySnapshot(
        Collections.emptySet(),
        Collections.emptySet(),
        DEFAULT_UPSTREAM_DNS
    );

    private ParcelFileDescriptor vpnInterface;
    private FileOutputStream tunOutputStream;
    private Thread workerThread;
    private ExecutorService forwardPool;

    public static boolean isServiceRunning() {
        return SERVICE_RUNNING.get();
    }

    public static void setStateListener(StateListener listener) {
        stateListener = listener;
    }

    private static void notifyState(boolean running, boolean stoppedExternally) {
        StateListener listener = stateListener;
        if (listener != null) {
            listener.onVpnStateChanged(running, stoppedExternally);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;

        if (ACTION_STOP.equals(action)) {
            stopVpnTunnel(false);
            removeForegroundNotification();
            stopSelf();
            return START_NOT_STICKY;
        }

        loadPolicyFromIntentOrDisk(intent);
        startForegroundWithType(buildNotification());

        if (ACTION_RELOAD.equals(action) && tunnelRunning.get() && vpnInterface != null) {
            // Hot-reload policy without dropping the active TUN interface
            updateNotification();
            return START_STICKY;
        }

        if (!tunnelRunning.get() || vpnInterface == null) {
            startVpnTunnel();
        } else {
            updateNotification();
        }

        return START_STICKY;
    }

    private void loadPolicyFromIntentOrDisk(Intent intent) {
        try {
            String inlineJson = intent != null ? intent.getStringExtra(EXTRA_POLICY_JSON) : null;
            String policyPath = intent != null ? intent.getStringExtra(EXTRA_POLICY_PATH) : null;

            if (inlineJson != null && !inlineJson.trim().isEmpty()) {
                currentPolicy = parsePolicyJson(inlineJson);
                return;
            }

            File policyFile = (policyPath != null && !policyPath.trim().isEmpty())
                ? new File(policyPath)
                : new File(getFilesDir(), AegisVpnBridge.POLICY_FILENAME);

            if (policyFile.exists() && policyFile.isFile()) {
                String text = readFileUtf8(policyFile);
                if (!text.trim().isEmpty()) {
                    currentPolicy = parsePolicyJson(text);
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Falha ao carregar politica VPN; mantendo configuracao atual: " + e.getMessage());
        }
    }

    private void startVpnTunnel() {
        try {
            Builder builder = new Builder()
                .setSession("AEGIS AI - Escudo DNS")
                .addAddress(VIRTUAL_TUN_IP, 32)
                .addDnsServer(VIRTUAL_DNS_IP)
                .addRoute(VIRTUAL_DNS_IP, 32)
                .setMtu(1400);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }

            // Mantem o proprio AEGIS AI fora do tunel para acesso direto a internet
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (PackageManager.NameNotFoundException e) {
                Log.w(TAG, "Pacote proprio nao encontrado ao excluir da VPN: " + e.getMessage());
            }

            ParcelFileDescriptor established = builder.establish();
            if (established == null) {
                Log.e(TAG, "VpnService.Builder.establish() retornou null (permissao ausente/revogada)");
                stopVpnTunnel(true);
                removeForegroundNotification();
                stopSelf();
                return;
            }

            vpnInterface = established;
            tunOutputStream = new FileOutputStream(established.getFileDescriptor());
            blockedQueriesCount.set(0L);
            lastNotificationUpdateMs.set(System.currentTimeMillis());

            if (forwardPool == null || forwardPool.isShutdown()) {
                forwardPool = Executors.newFixedThreadPool(8);
            }

            tunnelRunning.set(true);
            SERVICE_RUNNING.set(true);
            updateNotification();
            notifyState(true, false);

            final ParcelFileDescriptor tunRef = established;
            workerThread = new Thread(() -> runPacketLoop(tunRef), "AegisDnsPacketLoop");
            workerThread.setDaemon(true);
            workerThread.start();
        } catch (Exception e) {
            Log.e(TAG, "Erro ao iniciar tunel VPN: " + e.getMessage(), e);
            stopVpnTunnel(true);
            removeForegroundNotification();
            stopSelf();
        }
    }

    private void stopVpnTunnel(boolean stoppedExternally) {
        boolean wasRunning = tunnelRunning.getAndSet(false);
        SERVICE_RUNNING.set(false);

        Thread loopThread = workerThread;
        workerThread = null;
        if (loopThread != null) {
            loopThread.interrupt();
        }

        ExecutorService pool = forwardPool;
        forwardPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        ParcelFileDescriptor tun = vpnInterface;
        vpnInterface = null;
        tunOutputStream = null;
        if (tun != null) {
            try {
                tun.close();
            } catch (Exception ignored) {
            }
        }

        if (wasRunning) {
            notifyState(false, stoppedExternally);
        }
    }

    @Override
    public void onDestroy() {
        stopVpnTunnel(false);
        removeForegroundNotification();
        super.onDestroy();
    }

    @Override
    public void onRevoke() {
        stopVpnTunnel(true);
        removeForegroundNotification();
        stopSelf();
        super.onRevoke();
    }

    private void runPacketLoop(ParcelFileDescriptor tun) {
        FileInputStream inputStream = new FileInputStream(tun.getFileDescriptor());
        byte[] packetBuffer = new byte[32767];

        try {
            while (tunnelRunning.get() && !Thread.currentThread().isInterrupted()) {
                int length = inputStream.read(packetBuffer);
                if (length < 0) {
                    break;
                }
                if (length == 0) {
                    continue;
                }

                byte[] packetCopy = Arrays.copyOf(packetBuffer, length);
                ExecutorService pool = forwardPool;
                if (pool != null && !pool.isShutdown()) {
                    pool.execute(() -> handleDnsPacket(packetCopy));
                } else {
                    handleDnsPacket(packetCopy);
                }
            }
        } catch (Exception e) {
            if (tunnelRunning.get()) {
                Log.w(TAG, "Loop de pacotes VPN encerrado: " + e.getMessage());
            }
        } finally {
            try {
                inputStream.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void handleDnsPacket(byte[] packet) {
        if (!tunnelRunning.get()) return;

        ParsedDnsPacket dnsInfo = parseIpv4UdpDns(packet);
        if (dnsInfo == null) return;

        String qName = normalizeDomain(dnsInfo.qName);
        if (qName.isEmpty()) return;

        PolicySnapshot policy = currentPolicy;
        boolean allowed = matchesDomain(qName, policy.allowedDomains);
        boolean blocked = !allowed && matchesDomain(qName, policy.blockedDomains);

        if (blocked) {
            byte[] nxResponse = buildDnsNxDomainReply(packet, dnsInfo);
            if (nxResponse != null) {
                writePacketToTun(nxResponse);
            }
            blockedQueriesCount.incrementAndGet();
            throttledNotificationUpdate();
            return;
        }

        byte[] dnsPayload = Arrays.copyOfRange(
            packet,
            dnsInfo.dnsPayloadOffset,
            dnsInfo.dnsPayloadOffset + dnsInfo.dnsPayloadLength
        );
        byte[] upstreamReply = forwardDnsQuery(dnsPayload, policy.dnsIp);
        if (upstreamReply != null && upstreamReply.length >= 12) {
            byte[] ipReply = wrapIpv4UdpReply(packet, dnsInfo.udpHeaderOffset, upstreamReply);
            if (ipReply != null) {
                writePacketToTun(ipReply);
            }
        }
    }

    private void writePacketToTun(byte[] responsePacket) {
        FileOutputStream out = tunOutputStream;
        if (out == null || !tunnelRunning.get()) return;
        synchronized (tunWriteLock) {
            try {
                if (tunnelRunning.get() && tunOutputStream != null) {
                    out.write(responsePacket);
                }
            } catch (Exception e) {
                if (tunnelRunning.get()) {
                    Log.w(TAG, "Erro ao escrever pacote DNS na interface TUN: " + e.getMessage());
                }
            }
        }
    }

    private byte[] forwardDnsQuery(byte[] dnsPayload, String upstreamIp) {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            if (!protect(socket)) {
                Log.w(TAG, "Falha ao chamar protect(socket) para DNS upstream");
            }
            socket.setSoTimeout(3000);

            InetAddress address = InetAddress.getByName(upstreamIp);
            DatagramPacket req = new DatagramPacket(dnsPayload, dnsPayload.length, address, 53);
            socket.send(req);

            byte[] respBuffer = new byte[4096];
            DatagramPacket resp = new DatagramPacket(respBuffer, respBuffer.length);
            socket.receive(resp);
            return Arrays.copyOf(respBuffer, resp.getLength());
        } catch (Exception e) {
            return null;
        } finally {
            if (socket != null) {
                try {
                    socket.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static final class ParsedDnsPacket {
        final String qName;
        final int udpHeaderOffset;
        final int dnsPayloadOffset;
        final int dnsPayloadLength;
        final int questionEndOffset;

        ParsedDnsPacket(
            String qName,
            int udpHeaderOffset,
            int dnsPayloadOffset,
            int dnsPayloadLength,
            int questionEndOffset
        ) {
            this.qName = qName;
            this.udpHeaderOffset = udpHeaderOffset;
            this.dnsPayloadOffset = dnsPayloadOffset;
            this.dnsPayloadLength = dnsPayloadLength;
            this.questionEndOffset = questionEndOffset;
        }
    }

    private static ParsedDnsPacket parseIpv4UdpDns(byte[] packet) {
        if (packet == null || packet.length < 28) return null;

        int version = (packet[0] >>> 4) & 0x0F;
        if (version != 4) return null;

        int ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || packet.length < ihl + 8) return null;

        int protocol = packet[9] & 0xFF;
        if (protocol != 17) return null; // UDP

        int dstPort = ((packet[ihl + 2] & 0xFF) << 8) | (packet[ihl + 3] & 0xFF);
        if (dstPort != 53) return null;

        int udpLength = ((packet[ihl + 4] & 0xFF) << 8) | (packet[ihl + 5] & 0xFF);
        int dnsOffset = ihl + 8;
        int dnsLength = udpLength - 8;
        if (dnsLength < 12 || dnsOffset + dnsLength > packet.length) return null;

        int end = dnsOffset + dnsLength;
        int pos = dnsOffset + 12;
        int qdCount = ((packet[dnsOffset + 4] & 0xFF) << 8) | (packet[dnsOffset + 5] & 0xFF);
        if (qdCount < 1) return null;

        StringBuilder domainBuilder = new StringBuilder();
        int jumps = 0;
        int wireEndAfterQname = -1;

        while (pos < end) {
            int len = packet[pos] & 0xFF;
            if (len == 0) {
                if (wireEndAfterQname < 0) {
                    wireEndAfterQname = pos + 1;
                }
                break;
            }
            if ((len & 0xC0) == 0xC0) {
                if (pos + 1 >= end || jumps++ > 8) return null;
                if (wireEndAfterQname < 0) {
                    wireEndAfterQname = pos + 2;
                }
                int ptr = ((len & 0x3F) << 8) | (packet[pos + 1] & 0xFF);
                if (ptr < 12 || dnsOffset + ptr >= end) return null;
                pos = dnsOffset + ptr;
                continue;
            }
            pos += 1;
            if (pos + len > end) return null;
            if (domainBuilder.length() > 0) {
                domainBuilder.append('.');
            }
            domainBuilder.append(new String(packet, pos, len, StandardCharsets.US_ASCII));
            pos += len;
        }

        if (domainBuilder.length() == 0 || wireEndAfterQname < 0) return null;
        int questionEnd = Math.min(end, wireEndAfterQname + 4);

        return new ParsedDnsPacket(
            domainBuilder.toString(),
            ihl,
            dnsOffset,
            dnsLength,
            questionEnd
        );
    }

    private static byte[] buildDnsNxDomainReply(byte[] requestPacket, ParsedDnsPacket dnsInfo) {
        int headerOffset = dnsInfo.dnsPayloadOffset;
        int replyLen = Math.max(12, dnsInfo.questionEndOffset - headerOffset);
        if (headerOffset + replyLen > requestPacket.length) return null;

        byte[] dnsReply = Arrays.copyOfRange(requestPacket, headerOffset, headerOffset + replyLen);
        // Preserva RD, define QR=1 (resposta), AA=1, Opcode=0, TC=0
        dnsReply[2] = (byte) ((requestPacket[headerOffset + 2] & 0x01) | 0x84);
        // RA=1, Z=0, RCODE=3 (NXDOMAIN)
        dnsReply[3] = (byte) 0x83;
        // QDCOUNT mantido = 1; zera ANCOUNT, NSCOUNT e ARCOUNT
        dnsReply[4] = 0x00;
        dnsReply[5] = 0x01;
        dnsReply[6] = 0x00;
        dnsReply[7] = 0x00;
        dnsReply[8] = 0x00;
        dnsReply[9] = 0x00;
        dnsReply[10] = 0x00;
        dnsReply[11] = 0x00;

        return wrapIpv4UdpReply(requestPacket, dnsInfo.udpHeaderOffset, dnsReply);
    }

    private static byte[] wrapIpv4UdpReply(
        byte[] originalRequest,
        int udpHeaderOffset,
        byte[] newPayload
    ) {
        if (udpHeaderOffset < 20 || originalRequest.length < udpHeaderOffset + 8) return null;

        int totalLen = udpHeaderOffset + 8 + newPayload.length;
        if (totalLen > 65535) return null;

        byte[] out = new byte[totalLen];
        System.arraycopy(originalRequest, 0, out, 0, udpHeaderOffset);

        // Troca IP origem e destino
        System.arraycopy(originalRequest, 16, out, 12, 4);
        System.arraycopy(originalRequest, 12, out, 16, 4);

        out[2] = (byte) ((totalLen >>> 8) & 0xFF);
        out[3] = (byte) (totalLen & 0xFF);
        out[8] = 64; // TTL

        // Inverte portas origem e destino (53 <-> porta origem)
        out[udpHeaderOffset] = originalRequest[udpHeaderOffset + 2];
        out[udpHeaderOffset + 1] = originalRequest[udpHeaderOffset + 3];
        out[udpHeaderOffset + 2] = originalRequest[udpHeaderOffset];
        out[udpHeaderOffset + 3] = originalRequest[udpHeaderOffset + 1];

        int udpLen = 8 + newPayload.length;
        out[udpHeaderOffset + 4] = (byte) ((udpLen >>> 8) & 0xFF);
        out[udpHeaderOffset + 5] = (byte) (udpLen & 0xFF);
        // Checksum UDP 0 eh valido em IPv4
        out[udpHeaderOffset + 6] = 0;
        out[udpHeaderOffset + 7] = 0;

        System.arraycopy(newPayload, 0, out, udpHeaderOffset + 8, newPayload.length);

        // Recalcula checksum IPv4
        out[10] = 0;
        out[11] = 0;
        int ipChecksum = computeIpv4Checksum(out, udpHeaderOffset);
        out[10] = (byte) ((ipChecksum >>> 8) & 0xFF);
        out[11] = (byte) (ipChecksum & 0xFF);

        return out;
    }

    private static int computeIpv4Checksum(byte[] header, int length) {
        long sum = 0L;
        int i = 0;
        while (i < length - 1) {
            int word = ((header[i] & 0xFF) << 8) | (header[i + 1] & 0xFF);
            sum += word;
            i += 2;
        }
        if (i < length) {
            sum += ((header[i] & 0xFF) << 8);
        }
        while ((sum >>> 16) != 0L) {
            sum = (sum & 0xFFFFL) + (sum >>> 16);
        }
        return (int) (~sum) & 0xFFFF;
    }

    private static final class PolicySnapshot {
        final Set<String> blockedDomains;
        final Set<String> allowedDomains;
        final String dnsIp;

        PolicySnapshot(Set<String> blockedDomains, Set<String> allowedDomains, String dnsIp) {
            this.blockedDomains = blockedDomains;
            this.allowedDomains = allowedDomains;
            this.dnsIp = dnsIp;
        }
    }

    private static PolicySnapshot parsePolicyJson(String jsonText) throws Exception {
        JSONObject root = new JSONObject(jsonText);
        Set<String> blocked = new HashSet<>();
        Set<String> allowed = new HashSet<>();

        JSONArray rulesArray = root.optJSONArray("rules");
        if (rulesArray != null) {
            for (int i = 0; i < rulesArray.length(); i++) {
                JSONObject item = rulesArray.optJSONObject(i);
                if (item == null) continue;
                boolean enabled = item.optBoolean("enabled", true);
                if (!enabled) continue;

                String domain = normalizeDomain(item.optString("domain", ""));
                if (domain.isEmpty()) continue;

                String type = item.optString("type", "block").toLowerCase(Locale.ROOT);
                if ("allow".equals(type)) {
                    allowed.add(domain);
                } else if ("block".equals(type)) {
                    blocked.add(domain);
                }
            }
        }

        String dnsIp = DEFAULT_UPSTREAM_DNS;
        JSONObject settingsObj = root.optJSONObject("settings");
        if (settingsObj != null) {
            String candidate = settingsObj.optString("dnsIp", DEFAULT_UPSTREAM_DNS).trim();
            if (IPV4_PATTERN.matcher(candidate).matches()) {
                dnsIp = candidate;
            }
        }

        return new PolicySnapshot(
            Collections.unmodifiableSet(blocked),
            Collections.unmodifiableSet(allowed),
            dnsIp
        );
    }

    private static boolean matchesDomain(String domain, Set<String> domains) {
        if (domain.isEmpty() || domains.isEmpty()) return false;
        String current = domain;
        while (!current.isEmpty()) {
            if (domains.contains(current)) {
                return true;
            }
            int dot = current.indexOf('.');
            if (dot < 0 || dot + 1 >= current.length()) {
                break;
            }
            current = current.substring(dot + 1);
        }
        return false;
    }

    private static String normalizeDomain(String raw) {
        if (raw == null) return "";
        String clean = raw.trim().toLowerCase(Locale.ROOT);
        if (clean.startsWith("https://")) {
            clean = clean.substring(8);
        } else if (clean.startsWith("http://")) {
            clean = clean.substring(7);
        }
        int slashIdx = clean.indexOf('/');
        if (slashIdx >= 0) clean = clean.substring(0, slashIdx);
        int queryIdx = clean.indexOf('?');
        if (queryIdx >= 0) clean = clean.substring(0, queryIdx);
        int hashIdx = clean.indexOf('#');
        if (hashIdx >= 0) clean = clean.substring(0, hashIdx);

        int start = 0;
        int end = clean.length();
        while (start < end && clean.charAt(start) == '.') start++;
        while (end > start && clean.charAt(end - 1) == '.') end--;
        return clean.substring(start, end);
    }

    private static String readFileUtf8(File file) throws Exception {
        try (FileInputStream fis = new FileInputStream(file);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int read;
            while ((read = fis.read(buf)) != -1) {
                bos.write(buf, 0, read);
            }
            return bos.toString(StandardCharsets.UTF_8.name());
        }
    }

    private void startForegroundWithType(Notification notification) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                );
            } else {
                startForeground(NOTIFICATION_ID, notification);
            }
        } catch (Exception e) {
            Log.e(TAG, "Erro ao promover AegisVpnService para primeiro plano: " + e.getMessage(), e);
        }
    }

    private void removeForegroundNotification() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } else {
                stopForeground(true);
            }
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.cancel(NOTIFICATION_ID);
            }
        } catch (Exception ignored) {
        }
    }

    private void throttledNotificationUpdate() {
        long now = System.currentTimeMillis();
        long prev = lastNotificationUpdateMs.get();
        if (now - prev >= 1500L && lastNotificationUpdateMs.compareAndSet(prev, now)) {
            updateNotification();
        }
    }

    private void updateNotification() {
        try {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null && tunnelRunning.get()) {
                manager.notify(NOTIFICATION_ID, buildNotification());
            }
        } catch (Exception ignored) {
        }
    }

    private Notification buildNotification() {
        int pendingFlags = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M
            ? PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
            : PendingIntent.FLAG_UPDATE_CURRENT;

        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent openPending = PendingIntent.getActivity(this, 104, openIntent, pendingFlags);

        Intent stopIntent = new Intent(this, AegisVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPending = PendingIntent.getService(this, 105, stopIntent, pendingFlags);

        int iconRes = getApplicationInfo().icon != 0
            ? getApplicationInfo().icon
            : android.R.drawable.ic_lock_idle_lock;

        PolicySnapshot policy = currentPolicy;
        long blockedHits = blockedQueriesCount.get();
        String text = policy.blockedDomains.size() + " regra(s) · "
            + blockedHits + " bloqueio(s) DNS · Upstream " + policy.dnsIp;

        return new NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(iconRes)
            .setContentTitle("AEGIS AI - Escudo DNS ativo")
            .setContentText(text)
            .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPending)
            .addAction(0, "Parar Escudo", stopPending)
            .build();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager == null) return;
            NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID,
                "AEGIS AI - Escudo DNS",
                NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription("Notificacao persistente da VPN local de filtragem DNS do AEGIS AI.");
            channel.setShowBadge(false);
            manager.createNotificationChannel(channel);
        }
    }
}
