
import java.io.*;
import java.util.*;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

public class MaliciousEmailDetector {

    // Threat keyword lists (modifiable)
    private static final List<String> MALWARE_KEYWORDS = new ArrayList<>(Arrays.asList(
        "virus", "malware", "trojan", "ransomware", "spyware", "keylogger",
        "infected", "malicious", "backdoor", "rootkit", "worm", "exploit"
    ));

    private static final List<String> PHISHING_KEYWORDS = new ArrayList<>(Arrays.asList(
        "verify account", "suspended account", "click here", "urgent action",
        "confirm identity", "update payment", "security alert", "account locked",
        "verify now", "immediate action", "suspended service"
    ));

    private static final List<String> FINANCIAL_SCAM_KEYWORDS = new ArrayList<>(Arrays.asList(
        "lottery winner", "inheritance", "bank transfer", "wire money",
        "million dollars", "urgent payment", "tax refund", "cash prize",
        "selected winner", "claim money", "transfer funds"
    ));

    private static final List<String> SPAM_KEYWORDS = new ArrayList<>(Arrays.asList(
        "free money", "weight loss", "get rich quick", "work from home",
        "amazing offer", "limited time", "act now", "special promotion",
        "guaranteed", "risk free", "no obligation"
    ));

    // Suspicious indicators
    private static final Set<String> URL_SHORTENERS = new HashSet<>(Arrays.asList(
        "bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "bit.do", "rebrand.ly", "cutt.ly", "s.id", "shorte.st"
    ));

    private static final Set<String> SUSPICIOUS_TLDS = new HashSet<>(Arrays.asList(
        "ru", "cn", "tk", "pw", "top", "xyz", "gq", "ml", "ga", "cf"
    ));

    // Threat scoring values
    private static final int MALWARE_SCORE = 5;
    private static final int PHISHING_SCORE = 4;
    private static final int FINANCIAL_SCORE = 3;
    private static final int SPAM_SCORE = 1;

    // Risk level thresholds
    private static final int SAFE_THRESHOLD = 2;
    private static final int LOW_RISK_THRESHOLD = 5;
    private static final int MEDIUM_RISK_THRESHOLD = 8;

    private static final Stats STATS = new Stats();

    private static Scanner scanner = new Scanner(System.in);

    public static void main(String[] args) {
        System.out.println("=== Malicious Email Detection System ===");
        System.out.println("Welcome to the Email Security Scanner!");
        System.out.println();

        boolean running = true;
        while (running) {
            displayMenu();
            int choice = getUserChoice();

            switch (choice) {
                case 1:
                    scanSingleEmail();
                    break;
                case 2:
                    scanMultipleEmails();
                    break;
                case 3:
                    viewDetectionStatistics();
                    break;
                case 4:
                    updateThreatKeywords();
                    break;
                case 5:
                    running = false;
                    System.out.println("Thank you for using the Email Security Scanner!");
                    break;
                default:
                    System.out.println("Invalid choice. Please try again.");
            }
        }
    }

    private static void displayMenu() {
        System.out.println("\n=== Main Menu ===");
        System.out.println("1. Scan Single Email File");
        System.out.println("2. Scan Multiple Email Files");
        System.out.println("3. View Detection Statistics");
        System.out.println("4. Update Threat Keywords");
        System.out.println("5. Exit");
        System.out.print("Enter your choice (1-5): ");
    }

    private static int getUserChoice() {
        try {
            return Integer.parseInt(scanner.nextLine());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static void scanSingleEmail() {
        System.out.print("\nEnter the email file path (or 'sample.txt' for demo): ");
        String filePath = scanner.nextLine();

        if (filePath.equals("sample.txt")) {
            createSampleEmail();
            filePath = "sample.txt";
        }

        EmailAnalysisResult result = analyzeEmailFile(filePath);
        if (result != null) {
            STATS.record(result);
            displayDetailedResults(result);
        }
    }

    private static void scanMultipleEmails() {
        System.out.println("\nEnter email file paths (one per line, empty line to finish):");
        List<String> filePaths = new ArrayList<>();

        String input;
        while (!(input = scanner.nextLine()).isEmpty()) {
            filePaths.add(input);
        }

        if (filePaths.isEmpty()) {
            System.out.println("No files specified.");
            return;
        }

        System.out.println("\n=== Batch Scan Results ===");
        for (String filePath : filePaths) {
            EmailAnalysisResult result = analyzeEmailFile(filePath);
            if (result != null) {
                STATS.record(result);
                displaySummaryResults(result);
            }
        }
    }

    private static EmailAnalysisResult analyzeEmailFile(String filePath) {
        try {
            File file = new File(filePath);
            if (!file.exists()) {
                System.out.println("Error: File '" + filePath + "' not found.");
                return null;
            }

            List<String> emailLines = new ArrayList<>();
            BufferedReader reader = new BufferedReader(new FileReader(file));
            String line;

            while ((line = reader.readLine()) != null) {
                emailLines.add(line);
            }
            reader.close();

            return analyzeEmailContent(filePath, emailLines);

        } catch (IOException e) {
            System.out.println("Error reading file: " + e.getMessage());
            return null;
        }
    }

    private static EmailAnalysisResult analyzeEmailContent(String fileName, List<String> emailLines) {
        EmailAnalysisResult result = new EmailAnalysisResult(fileName);
        String originalContent = String.join("\n", emailLines);

        // Analyze each line for threats
        for (int i = 0; i < emailLines.size(); i++) {
            String rawLine = emailLines.get(i);
            String line = rawLine.toLowerCase();

            String section = "BODY";
            if (line.startsWith("subject:")) section = "SUBJECT";
            else if (line.startsWith("from:") || line.startsWith("to:")) section = "HEADERS";

            // Check for malware keywords
            for (String keyword : MALWARE_KEYWORDS) {
                if (line.contains(keyword)) {
                    result.addThreat("MALWARE", keyword, i + 1, MALWARE_SCORE, section);
                }
            }

            // Check for phishing keywords
            for (String keyword : PHISHING_KEYWORDS) {
                if (line.contains(keyword)) {
                    result.addThreat("PHISHING", keyword, i + 1, PHISHING_SCORE, section);
                }
            }

            // Check for financial scam keywords
            for (String keyword : FINANCIAL_SCAM_KEYWORDS) {
                if (line.contains(keyword)) {
                    result.addThreat("FINANCIAL", keyword, i + 1, FINANCIAL_SCORE, section);
                }
            }

            // Check for spam keywords
            for (String keyword : SPAM_KEYWORDS) {
                if (line.contains(keyword)) {
                    result.addThreat("SPAM", keyword, i + 1, SPAM_SCORE, section);
                }
            }

            // Suspicious sender email in From header
            if (line.startsWith("from:")) {
                Matcher m = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}").matcher(rawLine);
                if (m.find()) {
                    String email = m.group();
                    String domain = email.substring(email.indexOf('@') + 1).toLowerCase();
                    String tld = domain.contains(".") ? domain.substring(domain.lastIndexOf('.') + 1) : "";
                    if (SUSPICIOUS_TLDS.contains(tld) || isIPAddress(domain)) {
                        result.addThreat("SUSPICIOUS_EMAIL", "sender domain: " + domain, i + 1, 3, "HEADERS");
                    }
                }
            }
        }

        // Check for suspicious patterns
        checkSuspiciousPatterns(originalContent, emailLines, result);

        return result;
    }

    private static void checkSuspiciousPatterns(String originalContent, List<String> emailLines, EmailAnalysisResult result) {
        // URL detection with properties
        Pattern urlPattern = Pattern.compile("(?:https?://|www\\.)\\S+");
        Matcher urlMatcher = urlPattern.matcher(originalContent);
        while (urlMatcher.find()) {
            String url = urlMatcher.group();
            String urlLower = url.toLowerCase();
            int lineNumber = findLineNumber(emailLines, urlLower);
            String contextLower = lineNumber >= 1 ? emailLines.get(lineNumber - 1).toLowerCase() : "";
            String section = contextLower.startsWith("subject:") ? "SUBJECT" : ((contextLower.startsWith("from:") || contextLower.startsWith("to:")) ? "HEADERS" : "BODY");

            String host = extractDomain(urlLower);
            if (host != null) {
                // Shortened URLs
                for (String shortener : URL_SHORTENERS) {
                    if (host.contains(shortener)) {
                        result.addThreat("SUSPICIOUS_URL", "shortened URL: " + url, lineNumber, 2, section);
                        break;
                    }
                }

                // IP address URLs
                if (isIPAddress(host)) {
                    result.addThreat("SUSPICIOUS_URL", "IP address URL: " + url, lineNumber, 3, section);
                }

                // Suspicious TLD
                String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1) : "";
                if (SUSPICIOUS_TLDS.contains(tld)) {
                    result.addThreat("SUSPICIOUS_URL", "suspicious domain TLD: " + host, lineNumber, 3, section);
                }
            }
        }

        // Line-based content patterns
        for (int i = 0; i < emailLines.size(); i++) {
            String lineOriginal = emailLines.get(i);
            String line = lineOriginal.toLowerCase();
            String section = line.startsWith("subject:") ? "SUBJECT" : ((line.startsWith("from:") || line.startsWith("to:")) ? "HEADERS" : "BODY");

            int urlCount = countOccurrences(line, "http://") + countOccurrences(line, "https://");
            boolean hasRedirectParam = line.contains("redirect=") || line.contains("url=") || containsEncodedHttp(line);
            if (urlCount >= 2 || (urlCount >= 1 && hasRedirectParam)) {
                result.addThreat("SUSPICIOUS_URL", "multiple URLs/redirect pattern", i + 1, 2, section);
            }

            if (line.contains("!!!") || line.contains("!!!!")) {
                result.addThreat("SUSPICIOUS_PATTERN", "multiple exclamation marks", i + 1, 1, section);
            }

            long letterCount = lineOriginal.chars().filter(Character::isLetter).count();
            long capitalCount = lineOriginal.chars().filter(Character::isUpperCase).count();
            if (letterCount >= 8) {
                double ratio = letterCount > 0 ? (double) capitalCount / (double) letterCount : 0.0;
                if (ratio > 0.6 && capitalCount >= 6) {
                    result.addThreat("SUSPICIOUS_PATTERN", "excessive capital letters", i + 1, 1, section);
                }
            }
        }
    }

    private static String repeat(String s, int times) {
        StringBuilder sb = new StringBuilder(s.length() * Math.max(times, 0));
        for (int i = 0; i < times; i++) sb.append(s);
        return sb.toString();
    }

    private static void displayDetailedResults(EmailAnalysisResult result) {
        System.out.println("\n" + repeat("=", 50));
        System.out.println("EMAIL SCAN RESULTS");
        System.out.println(repeat("=", 50));
        System.out.println("File: " + result.fileName);
        System.out.println("Threat Level: " + result.getRiskLevel());
        System.out.println("Total Score: " + result.totalScore + " points");
        System.out.println("Threats Found: " + result.threats.size());

        if (result.threats.isEmpty()) {
            System.out.println("\n✅ No threats detected - Email appears safe");
        } else {
            System.out.println("\n⚠️  DETECTED THREATS:");
            System.out.println(repeat("-", 30));

            for (ThreatInfo threat : result.threats) {
                System.out.printf("• Line %d [%s]: \"%s\" (%s - %d points)\n",
                    threat.lineNumber > 0 ? threat.lineNumber : 0,
                    threat.section,
                    threat.keyword,
                    threat.category,
                    threat.score);
            }
        }

        System.out.println("\n📋 RECOMMENDATION:");
        System.out.println(getSecurityRecommendation(result.getRiskLevel()));
        System.out.println(repeat("=", 50));
    }

    private static void displaySummaryResults(EmailAnalysisResult result) {
        System.out.printf("%-25s | %-12s | %3d points | %2d threats\n", 
            result.fileName, 
            result.getRiskLevel(), 
            result.totalScore, 
            result.threats.size());
    }

    private static String getSecurityRecommendation(String riskLevel) {
        switch (riskLevel) {
            case "HIGH RISK":
                return "🚨 DO NOT OPEN - Likely malicious content detected. Delete immediately.";
            case "MEDIUM RISK":
                return "⚠️  CAUTION - Suspicious content detected. Verify sender before opening.";
            case "LOW RISK":
                return "🔍 BE CAREFUL - Some spam indicators found. Check content carefully.";
            default:
                return "✅ Email appears safe, but always remain vigilant.";
        }
    }

    // ===== Helper utilities =====
    private static String extractDomain(String url) {
        try {
            String u = url;
            if (u.startsWith("http://")) u = u.substring(7);
            else if (u.startsWith("https://")) u = u.substring(8);
            if (u.startsWith("www.")) u = u.substring(4);
            int slash = u.indexOf('/');
            if (slash >= 0) u = u.substring(0, slash);
            int q = u.indexOf('?');
            if (q >= 0) u = u.substring(0, q);
            return u;
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isIPAddress(String host) {
        if (host == null) return false;
        // IPv4
        if (host.matches("(\\d{1,3}\\.){3}\\d{1,3}")) return true;
        // IPv6 (simplified)
        return host.contains(":");
    }

    private static int findLineNumber(List<String> lines, String snippetLower) {
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).toLowerCase().contains(snippetLower)) return i + 1;
        }
        return 0;
    }

    private static int countOccurrences(String text, String sub) {
        int count = 0, idx = 0;
        while ((idx = text.indexOf(sub, idx)) != -1) {
            count++;
            idx += sub.length();
        }
        return count;
    }

    private static boolean containsEncodedHttp(String line) {
        return line.contains("http%3a%2f%2f") || line.contains("http%3A%2F%2F") ||
               line.contains("https%3a%2f%2f") || line.contains("https%3A%2F%2F");
    }

    // ===== Stats and UI actions =====
    private static void viewDetectionStatistics() {
        System.out.println("\n=== Detection Statistics ===");
        STATS.print();
    }

    private static void updateThreatKeywords() {
        while (true) {
            System.out.println("\n=== Update Threat Keywords ===");
            System.out.println("1. Malware Keywords");
            System.out.println("2. Phishing Keywords");
            System.out.println("3. Financial Scam Keywords");
            System.out.println("4. Spam Keywords");
            System.out.println("5. Back to Main Menu");
            System.out.print("Choose a category (1-5): ");
            String choice = scanner.nextLine();
            if ("5".equals(choice)) break;

            List<String> target = null;
            String name = "";
            switch (choice) {
                case "1": target = MALWARE_KEYWORDS; name = "Malware"; break;
                case "2": target = PHISHING_KEYWORDS; name = "Phishing"; break;
                case "3": target = FINANCIAL_SCAM_KEYWORDS; name = "Financial"; break;
                case "4": target = SPAM_KEYWORDS; name = "Spam"; break;
                default: System.out.println("Invalid choice."); continue;
            }

            System.out.println("Current " + name + " keywords: " + target);
            System.out.print("Add or Remove? (a/r, or 'b' to go back): ");
            String ar = scanner.nextLine().trim().toLowerCase();
            if (ar.startsWith("b")) continue;
            if (ar.startsWith("a")) {
                System.out.print("Enter keyword to add: ");
                String kw = scanner.nextLine().trim().toLowerCase();
                if (!kw.isEmpty() && !target.contains(kw)) {
                    target.add(kw);
                    System.out.println("Added: " + kw);
                } else {
                    System.out.println("No change (empty or already present).");
                }
            } else if (ar.startsWith("r")) {
                System.out.print("Enter keyword to remove: ");
                String kw = scanner.nextLine().trim().toLowerCase();
                if (target.remove(kw)) {
                    System.out.println("Removed: " + kw);
                } else {
                    System.out.println("Keyword not found.");
                }
            } else {
                System.out.println("Invalid action.");
            }
        }
    }

    static class Stats {
        int totalScans = 0;
        Map<String, Integer> riskCounts = new LinkedHashMap<>();
        Map<String, Integer> categoryCounts = new LinkedHashMap<>();
        Map<String, Integer> keywordCounts = new LinkedHashMap<>();

        void record(EmailAnalysisResult res) {
            totalScans++;
            String risk = res.getRiskLevel();
            riskCounts.put(risk, riskCounts.getOrDefault(risk, 0) + 1);
            for (ThreatInfo t : res.threats) {
                categoryCounts.put(t.category, categoryCounts.getOrDefault(t.category, 0) + 1);
                keywordCounts.put(t.keyword, keywordCounts.getOrDefault(t.keyword, 0) + 1);
            }
        }

        void print() {
            System.out.println("Total Scans: " + totalScans);
            if (totalScans == 0) return;
            System.out.println("Risk Levels:");
            for (Map.Entry<String, Integer> e : riskCounts.entrySet()) {
                System.out.printf("- %-12s : %d\n", e.getKey(), e.getValue());
            }
            System.out.println("Categories:");
            for (Map.Entry<String, Integer> e : categoryCounts.entrySet()) {
                System.out.printf("- %-12s : %d\n", e.getKey(), e.getValue());
            }
            System.out.println("Top Keywords:");
            keywordCounts.entrySet().stream()
                .sorted((a,b) -> Integer.compare(b.getValue(), a.getValue()))
                .limit(5)
                .forEach(e -> System.out.printf("- %-20s : %d\n", e.getKey(), e.getValue()));
        }
    }

    private static void displayHelp() {
        System.out.println("\n=== Help & Information ===");
        System.out.println("This tool scans email files for malicious content including:");
        System.out.println("• Malware-related keywords (virus, trojan, etc.)");
        System.out.println("• Phishing attempts (account verification, urgent action)");
        System.out.println("• Financial scams (lottery, inheritance, wire money)");
        System.out.println("• Spam indicators (free money, get rich quick)");
        System.out.println("• Suspicious patterns (shortened URLs, excessive caps)");

        System.out.println("\nWould you like to create a sample email for testing? (y/n): ");
        String choice = scanner.nextLine();
        if (choice.toLowerCase().startsWith("y")) {
            createSampleEmail();
            System.out.println("Sample email created as 'sample.txt'");
        }
    }

    private static void createSampleEmail() {
        try {
            PrintWriter writer = new PrintWriter(new FileWriter("sample.txt"));
            writer.println("Subject: URGENT: Your Account Has Been Compromised!");
            writer.println("From: security@suspicious-bank.com");
            writer.println("To: user@email.com");
            writer.println("");
            writer.println("Dear Valued Customer,");
            writer.println("");
            writer.println("Your bank account has been SUSPENDED due to suspicious activity!");
            writer.println("We detected a virus attempting to access your account.");
            writer.println("");
            writer.println("URGENT ACTION REQUIRED:");
            writer.println("Click here immediately to verify your account: http://bit.ly/fake-bank");
            writer.println("Failure to verify within 24 hours will result in permanent closure.");
            writer.println("");
            writer.println("We need you to confirm your:");
            writer.println("- Username and password");
            writer.println("- Credit card details");
            writer.println("- Social security number");
            writer.println("");
            writer.println("This is a LIMITED TIME offer to secure your account!!!");
            writer.println("Act now or risk losing access forever.");
            writer.println("");
            writer.println("Best regards,");
            writer.println("Security Team");
            writer.println("Definitely Real Bank");
            writer.close();
        } catch (IOException e) {
            System.out.println("Error creating sample file: " + e.getMessage());
        }
    }

    // Inner classes for data structure
    static class EmailAnalysisResult {
        String fileName;
        List<ThreatInfo> threats;
        int totalScore;

        public EmailAnalysisResult(String fileName) {
            this.fileName = fileName;
            this.threats = new ArrayList<>();
            this.totalScore = 0;
        }

        public void addThreat(String category, String keyword, int lineNumber, int score) {
            addThreat(category, keyword, lineNumber, score, "BODY");
        }

        public void addThreat(String category, String keyword, int lineNumber, int score, String section) {
            threats.add(new ThreatInfo(category, keyword, lineNumber, score, section));
            totalScore += score;
        }

        public String getRiskLevel() {
            if (totalScore <= SAFE_THRESHOLD) return "SAFE";
            if (totalScore <= LOW_RISK_THRESHOLD) return "LOW RISK";
            if (totalScore <= MEDIUM_RISK_THRESHOLD) return "MEDIUM RISK";
            return "HIGH RISK";
        }
    }

    static class ThreatInfo {
        String category;
        String keyword;
        int lineNumber;
        int score;
        String section;

        public ThreatInfo(String category, String keyword, int lineNumber, int score) {
            this(category, keyword, lineNumber, score, "BODY");
        }

        public ThreatInfo(String category, String keyword, int lineNumber, int score, String section) {
            this.category = category;
            this.keyword = keyword;
            this.lineNumber = lineNumber;
            this.score = score;
            this.section = section;
        }
    }
}
