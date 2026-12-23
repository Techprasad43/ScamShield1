package com.scamshield;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** On-device, rule-based scam analysis. No Android imports, so it is easy to test. */
public final class ScamDetector {
    public static final int WARN_AT = 50;

    public static final class Result {
        public int score;
        public String topic = "General";
        public final Set<String> dna = new LinkedHashSet<>();      // attack pattern
        public final Set<String> tactics = new LinkedHashSet<>();  // social engineering
        public final List<String> evidence = new ArrayList<>();    // exact words
        public final Set<String> domains = new LinkedHashSet<>();
        public boolean isSuspicious() { return score >= WARN_AT; }
        public String level() { return score >= 70 ? "High risk" : score >= WARN_AT ? "Suspicious" : score >= 20 ? "Be careful" : "No strong scam signs"; }
    }

    private static final class Rule {
        final Pattern pattern; final int weight; final String signal; final String tactic;
        Rule(String regex, int weight, String signal, String tactic) {
            this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
            this.weight = weight; this.signal = signal; this.tactic = tactic;
        }
    }

    private static final Rule[] RULES = {
        new Rule("(https?://|www\\.)[^\\s\"]+", 20, "Link", "Curiosity"),
        new Rule("\\b(bit\\.ly|tinyurl\\.com|cutt\\.ly|is\\.gd|t\\.ly|rb\\.gy)/[^\\s\"]*", 30, "Hidden link", "Curiosity"),
        new Rule("\\.apk\\b|\\b(anydesk|teamviewer|quicksupport)\\b", 60, "Remote access", "Trust"),
        new Rule("(?<!not )(?<!never )\\b(share|send|tell|enter|provide)\\b[^.!?]{0,30}\\b(otp|upi pin|pin|cvv|password)\\b", 60, "Credential request", "Trust"),
        new Rule("\\b(kyc|pan|account|a/c|card|sim)\\b[^.!?]{0,40}\\b(block(ed)?|suspend(ed)?|suspension|expir(e|ed|es)|deactivat(e|ed|ion))\\b", 35, "Account threat", "Fear"),
        new Rule("\\b(customer (support|care)|bank (officer|manager|team)|support team|rbi|income tax)\\b", 20, "Impersonation", "Authority"),
        new Rule("\\b(won|winner|lottery|prize|cashback|reward|free gift)\\b", 30, "Prize bait", "Reward"),
        new Rule("\\b(urgent(ly)?|immediately|within \\d+ hours?|today only|last chance|act now)\\b", 20, "Urgency", "Urgency"),
        new Rule("\\b(pay|transfer|deposit)\\b[^.!?]{0,30}(\\brs\\.?|\u20b9|\\binr\\b|\\bfee\\b|\\bamount\\b|\\bmoney\\b)|\\bprocessing fee\\b", 35, "Payment request", "Trust"),
        new Rule("\\b(work from home|part[- ]time job|daily income|guaranteed returns?|double your money|instant loan|pre-?approved loan)\\b", 35, "Too-good offer", "Reward"),
        new Rule("\\b(digital arrest|arrest warrant|customs|narcotics)\\b|\\bparcel\\b[^.!?]{0,30}\\bseized\\b", 50, "Police threat", "Threat"),
    };

    private static final Pattern DOMAIN = Pattern.compile("(?:https?://|www\\.)?((?:[a-z0-9-]+\\.)+[a-z]{2,})/", Pattern.CASE_INSENSITIVE);

    public static Result analyze(String text) {
        String t = text == null ? "" : text;
        Result r = new Result();
        for (Rule rule : RULES) {
            Matcher m = rule.pattern.matcher(t);
            if (m.find()) {
                r.score += rule.weight;
                r.dna.add(rule.signal);
                r.tactics.add(rule.tactic);
                r.evidence.add(m.group());
            }
        }
        r.score = Math.min(r.score, 100);
        Matcher d = DOMAIN.matcher(t);
        while (d.find()) r.domains.add(d.group(1).toLowerCase(Locale.ROOT));
        r.topic = topic(t.toLowerCase(Locale.ROOT), r);
        return r;
    }

    private static String topic(String t, Result r) {
        if (t.matches("(?s).*(\\bkyc\\b|\\bverif|account suspen|account block).*")) return "KYC";
        if (t.contains("loan")) return "Loan";
        if (r.dna.contains("Police threat")) return "Police / parcel";
        if (r.dna.contains("Prize bait")) return "Prize";
        if (r.dna.contains("Too-good offer")) return "Job / investment";
        if (r.dna.contains("Remote access")) return "Fake support";
        if (r.dna.contains("Credential request")) return "OTP theft";
        return "General";
    }

    public static String nextStep(Result r) {
        if (r.dna.contains("Credential request")) return "They may use your OTP or password to take money.";
        if (r.dna.contains("Remote access")) return "They may control your phone and open your bank app.";
        if (r.dna.contains("Police threat")) return "They may keep you on a call and demand money.";
        if (r.dna.contains("Prize bait") || r.dna.contains("Too-good offer")) return "You may be asked to pay a fee first.";
        if (r.topic.equals("KYC")) return "A fake login page and then an OTP request.";
        if (r.dna.contains("Link") || r.dna.contains("Hidden link")) return "A fake login page may ask for your details.";
        return "No clear next step.";
    }

    public static List<String> actions(Result r) {
        List<String> a = new ArrayList<>();
        if (r.score < 20) { a.add("Stay alert and verify unknown senders"); return a; }
        if (r.dna.contains("Link") || r.dna.contains("Hidden link")) a.add("Do not open the link");
        a.add("Do not share any OTP, PIN or password");
        if (r.dna.contains("Remote access")) a.add("Do not install any app they send");
        a.add("Check in the official app or website");
        a.add("Block the sender and report at cybercrime.gov.in or call 1930");
        return a;
    }
}
