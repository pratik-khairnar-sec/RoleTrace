package com.roletrace.util;

import java.util.HashMap;
import java.util.Map;

/**
 * Estimates the randomness quality of a token value using Shannon entropy, to flag
 * session/reset/recovery tokens that look predictable or weakly generated (e.g. short
 * numeric sequences, timestamps, incrementing IDs, low-alphabet values) rather than a
 * cryptographically random secret.
 *
 * <p>This is a structural/statistical estimate computed once at first observation of a raw
 * value, never the raw value itself, and is stored on {@code TokenArtifact} as a plain number -
 * consistent with RoleTrace never persisting secrets.</p>
 */
public final class Entropy {

    private Entropy() { }

    /** Shannon entropy in bits per character, based on this string's own character distribution. */
    public static double bitsPerCharacter(String value) {
        if (value == null || value.isEmpty()) return 0.0;
        Map<Character, Integer> counts = new HashMap<>();
        for (char c : value.toCharArray()) {
            counts.merge(c, 1, Integer::sum);
        }
        double length = value.length();
        double entropy = 0.0;
        for (int count : counts.values()) {
            double p = count / length;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    /**
     * A rough estimate of total randomness in bits: character-distribution entropy multiplied
     * by length. This deliberately errs conservative (it is an upper bound estimate based only
     * on the single observed value, not a true measurement of the generator's entropy, which
     * would require many samples) - findings built on this are labeled accordingly.
     */
    public static double estimatedTotalBits(String value) {
        if (value == null || value.isEmpty()) return 0.0;
        return bitsPerCharacter(value) * value.length();
    }

    /** True if the value is purely numeric (a common low-entropy pattern for reset/OTP-style tokens). */
    public static boolean isPurelyNumeric(String value) {
        return value != null && !value.isEmpty() && value.chars().allMatch(Character::isDigit);
    }

    /** True if the value looks like a Unix timestamp (10 or 13 digit number in a plausible recent range). */
    public static boolean looksLikeTimestamp(String value) {
        if (!isPurelyNumeric(value)) return false;
        if (value.length() != 10 && value.length() != 13) return false;
        try {
            long v = Long.parseLong(value);
            long seconds = value.length() == 13 ? v / 1000 : v;
            // Roughly year 2001 to year 2100 - a generous plausibility window, not a precise check.
            return seconds > 978_307_200L && seconds < 4_102_444_800L;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}
