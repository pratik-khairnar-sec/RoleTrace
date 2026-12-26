package com.roletrace.enterprise;

import java.util.regex.Pattern;

/**
 * Module 17: Normalizes volatile path identifiers (numeric IDs, UUIDs, ObjectIds, hashes)
 * into canonical route templates for aggregation, coverage, and deduplication.
 */
public final class RouteNormalizer {

    private static final Pattern UUID_SEG = Pattern.compile(
        "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );
    private static final Pattern OBJECT_ID = Pattern.compile("^[0-9a-fA-F]{24}$");
    private static final Pattern HEX_HASH = Pattern.compile("^[0-9a-fA-F]{32,128}$");
    private static final Pattern NUMERIC = Pattern.compile("^\\d+$");
    private static final Pattern EMAIL = Pattern.compile("^[^@/\\s]+@[^@/\\s]+\\.[^@/\\s]+$");

    private RouteNormalizer() {}

    public static String normalize(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) return "/";
        String clean = rawPath.split("\\?", 2)[0].split("#", 2)[0].trim();
        if (clean.isEmpty()) return "/";
        String[] parts = clean.split("/");
        StringBuilder out = new StringBuilder();
        for (String part : parts) {
            if (part.isEmpty()) continue;
            out.append('/');
            if (UUID_SEG.matcher(part).matches()) {
                out.append("{uuid}");
            } else if (OBJECT_ID.matcher(part).matches()) {
                out.append("{oid}");
            } else if (HEX_HASH.matcher(part).matches()) {
                out.append("{hash}");
            } else if (NUMERIC.matcher(part).matches()) {
                out.append("{id}");
            } else if (EMAIL.matcher(part).matches()) {
                out.append("{email}");
            } else {
                out.append(part);
            }
        }
        return out.length() == 0 ? "/" : out.toString();
    }
}
