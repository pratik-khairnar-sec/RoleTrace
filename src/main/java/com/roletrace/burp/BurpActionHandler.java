package com.roletrace.burp;

/**
 * Interface allowing UI components to invoke native Burp Suite actions
 * (Send to Repeater, Send to Intruder) via the Montoya API.
 */
public interface BurpActionHandler {
    void sendToRepeater(String rawRequest, String tabTitle);
    void sendToIntruder(String rawRequest);
}
