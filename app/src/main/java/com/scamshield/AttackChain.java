package com.scamshield;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Links related suspicious events: same sender, domain, topic or similar Scam DNA, within 3 days. */
public final class AttackChain {
    private static final long WINDOW_MS = 3L * 24 * 60 * 60 * 1000;

    public static final class Event {
        public final long time; public final String source, sender, text;
        public final ScamDetector.Result result;
        public Event(long time, String source, String sender, String text) {
            this.time = time; this.source = source; this.sender = sender; this.text = text;
            this.result = ScamDetector.analyze(text);
        }
    }

    /** Returns the chain that ends at latest, oldest first (always includes latest). */
    public static List<Event> find(Event latest, List<Event> history) {
        List<Event> chain = new ArrayList<>();
        chain.add(latest);
        if (latest.result.score < 20) return chain;
        List<Event> rest = new ArrayList<>(history);
        boolean added = true;
        while (added) {
            added = false;
            for (int i = rest.size() - 1; i >= 0; i--) {
                Event e = rest.get(i);
                if (e.result.score < 20 || e.text.equals(latest.text)) continue;
                for (Event c : chain) {
                    if (related(c, e)) { chain.add(rest.remove(i)); added = true; break; }
                }
            }
        }
        Collections.sort(chain, (a, b) -> Long.compare(a.time, b.time));
        return chain;
    }

    private static boolean related(Event a, Event b) {
        if (Math.abs(a.time - b.time) > WINDOW_MS) return false;
        if (!a.sender.isEmpty() && a.sender.equals(b.sender)) return true;
        if (!Collections.disjoint(a.result.domains, b.result.domains)) return true;
        if (!a.result.topic.equals("General") && a.result.topic.equals(b.result.topic)) return true;
        int same = 0;
        for (String s : a.result.dna) if (b.result.dna.contains(s)) same++;
        return same >= 2;
    }
}
