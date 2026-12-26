package com.roletrace.enterprise;

import com.roletrace.util.Hashing;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Module 13: Tamper-evident SHA-256 hash-chained JSONL audit log for SOC 2 and regulated assessments.
 */
public final class AuditTrailLogger {

    public static final String GENESIS_HASH = "0".repeat(64);

    public record AuditEntry(long seq, String timestamp, String eventType, String detail, String prevHash, String hash) {
        public String toJsonLine() {
            return "{\"seq\":" + seq
                + ",\"timestamp\":" + JsonUtil.quote(timestamp)
                + ",\"event\":" + JsonUtil.quote(eventType)
                + ",\"detail\":" + JsonUtil.quote(detail)
                + ",\"prev_hash\":" + JsonUtil.quote(prevHash)
                + ",\"hash\":" + JsonUtil.quote(hash) + "}";
        }
    }

    private final List<AuditEntry> entries = new ArrayList<>();
    private String lastHash = GENESIS_HASH;

    public synchronized AuditEntry record(String eventType, String detail) {
        long seq = entries.size() + 1L;
        String ts = Instant.now().toString();
        String safeDetail = EvidenceRedactor.redact(detail == null ? "" : detail);
        String payload = seq + "|" + ts + "|" + eventType + "|" + safeDetail + "|" + lastHash;
        String hash = Hashing.sha256Hex(payload);
        AuditEntry entry = new AuditEntry(seq, ts, eventType, safeDetail, lastHash, hash);
        entries.add(entry);
        lastHash = hash;
        return entry;
    }

    public synchronized List<AuditEntry> entries() {
        return Collections.unmodifiableList(new ArrayList<>(entries));
    }

    public synchronized boolean verifyChain() {
        String expectedPrev = GENESIS_HASH;
        for (AuditEntry e : entries) {
            if (!expectedPrev.equals(e.prevHash())) return false;
            String payload = e.seq() + "|" + e.timestamp() + "|" + e.eventType() + "|" + e.detail() + "|" + e.prevHash();
            if (!Hashing.sha256Hex(payload).equals(e.hash())) return false;
            expectedPrev = e.hash();
        }
        return true;
    }

    public synchronized String toJsonl() {
        StringBuilder sb = new StringBuilder();
        for (AuditEntry e : entries) sb.append(e.toJsonLine()).append('\n');
        return sb.toString();
    }
}
