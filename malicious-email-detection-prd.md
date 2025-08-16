# Malicious Email Detection Project - Product Requirements Document (PRD)

## Project Overview

**Project Name:** Malicious Email Detection System  
**Target Audience:** Beginner Java developers  
**Complexity Level:** Simple - Single Java file implementation  
**Development Time:** 2-3 days for beginners  

## Project Description

This project creates a basic email security scanner that detects potentially malicious emails by analyzing their content for suspicious keywords and patterns. The system helps identify emails that might contain threats, spam, or malicious content before they reach users.

## Learning Objectives

By completing this project, you will learn:
- Basic Java file handling and string manipulation
- Email content parsing and analysis
- Pattern matching using regular expressions
- Simple security threat detection algorithms
- Console-based user interface development
- Object-oriented programming concepts

## Core Features

### 1. Email Content Scanner
- **Purpose:** Analyze email text for suspicious content
- **Functionality:** 
  - Read email content from text files
  - Scan for predefined malicious keywords
  - Detect suspicious URL patterns
  - Check for common phishing indicators

### 2. Threat Classification System
- **Purpose:** Categorize detected threats by severity
- **Categories:**
  - **High Risk:** Contains malware-related keywords (virus, malware, trojan, etc.)
  - **Medium Risk:** Suspicious financial keywords (urgent payment, bank details, etc.)
  - **Low Risk:** General spam indicators (free money, lottery winner, etc.)
  - **Safe:** No suspicious content detected

### 3. Reporting Module
- **Purpose:** Generate detailed scan results
- **Features:**
  - Display threat level and category
  - List detected suspicious keywords
  - Show line numbers where threats were found
  - Provide security recommendations

## Technical Requirements

### Programming Language
- **Java 8 or higher**
- **Single file implementation** (all code in one .java file)
- **No external dependencies** (uses only standard Java libraries)

### Input/Output
- **Input:** Text files containing email content
- **Output:** Console-based reports showing scan results

### Core Classes and Methods Structure
```java
public class MaliciousEmailDetector {
    // Main method - program entry point
    // scanEmailFile() - reads and analyzes email files
    // detectThreats() - identifies malicious patterns
    // classifyThreat() - determines threat severity
    // generateReport() - creates detailed security report
}
```

## Functional Specifications

### 1. Email File Processing
- Read email content from .txt files
- Handle multiple email files in sequence
- Support basic email formats (plain text)
- Parse subject lines and message bodies separately

### 2. Threat Detection Algorithms

#### Keyword-Based Detection
- **Malware Keywords:** virus, malware, trojan, ransomware, spyware, keylogger
- **Phishing Keywords:** verify account, suspended account, click here, urgent action
- **Financial Scam Keywords:** lottery winner, inheritance, bank transfer, wire money
- **Spam Keywords:** free money, weight loss, get rich quick, work from home

#### Pattern-Based Detection
- **Suspicious URLs:** Multiple redirects, shortened URLs, suspicious domains
- **Email Addresses:** Spoofed sender addresses, suspicious domains
- **Content Patterns:** Excessive use of capital letters, multiple exclamation marks

### 3. Risk Assessment
- **Scoring System:** Assign points based on threat type and frequency
- **Thresholds:** 
  - 0-2 points: Safe
  - 3-5 points: Low Risk
  - 6-8 points: Medium Risk
  - 9+ points: High Risk

## User Interface Design

### Console Menu System
```
=== Malicious Email Detection System ===
1. Scan Single Email File
2. Scan Multiple Email Files
3. View Detection Statistics
4. Update Threat Keywords
5. Exit

Enter your choice: 
```

### Scan Results Display
```
=== Email Scan Results ===
File: suspicious_email.txt
Threat Level: HIGH RISK
Score: 12 points

Detected Threats:
- Line 3: "virus" (Malware keyword)
- Line 7: "click here immediately" (Phishing pattern)
- Line 12: "bank details required" (Financial scam)

Recommendation: DO NOT OPEN - Potential malware/phishing attempt
```

## Implementation Guide

### Step 1: Project Setup
1. Create a new Java file: `MaliciousEmailDetector.java`
2. Set up basic project structure with main method
3. Create sample email files for testing

### Step 2: Core Detection Engine
1. Implement keyword detection arrays
2. Create threat scoring algorithm
3. Add pattern matching for URLs and email addresses
4. Build risk classification logic

### Step 3: File Processing Module
1. Add file reading capabilities
2. Implement line-by-line content analysis
3. Create threat tracking and counting
4. Build comprehensive reporting system

### Step 4: User Interface
1. Design console menu system
2. Add user input validation
3. Implement interactive scanning options
4. Create formatted output displays

### Step 5: Testing and Validation
1. Create diverse test email samples
2. Test with various threat scenarios
3. Validate detection accuracy
4. Optimize performance for larger files

## Sample Email Test Cases

### Test Case 1: High-Risk Malware Email
```
Subject: URGENT: Your computer is infected!
Dear User,
Your computer has been infected with a dangerous virus.
Click here immediately to download our antivirus software.
Do not delay as your personal data may be compromised.
```

### Test Case 2: Medium-Risk Phishing Email
```
Subject: Account Verification Required
Dear Customer,
Your bank account has been suspended due to suspicious activity.
Please verify your account details by clicking the link below.
Provide your username, password, and credit card details.
```

### Test Case 3: Low-Risk Spam Email
```
Subject: Congratulations! You've won $1,000,000!
Dear Lucky Winner,
You have been selected as our lottery winner!
Claim your free money by responding to this email.
This is a limited time offer - act now!
```

## Expected Deliverables

1. **Single Java File:** Complete implementation in `MaliciousEmailDetector.java`
2. **Test Email Files:** 5-10 sample email files for testing
3. **User Manual:** Simple documentation explaining how to use the system
4. **Demo Results:** Screenshots or text output showing successful threat detection

## Success Criteria

- Successfully detects malicious keywords in email content
- Correctly classifies threats by risk level
- Generates clear, informative scan reports
- Handles file input/output without errors
- Provides user-friendly console interface
- Demonstrates basic cybersecurity concepts

## Extension Ideas (Optional)

For students who want to enhance the project:

1. **Email Header Analysis:** Parse and analyze email headers for spoofing
2. **Machine Learning Integration:** Simple word frequency analysis
3. **Database Storage:** Save scan results to a simple file database
4. **Web Interface:** Convert to a basic web application
5. **Real-time Monitoring:** Monitor a folder for new email files
6. **Custom Rules:** Allow users to add custom threat keywords
7. **Quarantine System:** Move suspicious emails to a quarantine folder

## Learning Resources

### Recommended Reading
- Java file I/O operations
- String manipulation and regular expressions
- Basic cybersecurity concepts
- Email security best practices

### Helpful Java Concepts
- File and FileReader classes
- String methods (contains, toLowerCase, matches)
- Arrays and ArrayList collections
- Pattern and Matcher for regex
- Scanner for user input
- Exception handling for file operations

## Project Timeline

### Day 1: Foundation
- Set up project structure
- Implement basic file reading
- Create keyword detection arrays
- Build simple threat scoring

### Day 2: Core Features
- Complete threat classification system
- Add pattern matching capabilities
- Implement comprehensive reporting
- Create user interface menu

### Day 3: Testing and Polish
- Test with various email samples
- Debug and optimize code
- Add error handling
- Create documentation and demo

## Conclusion

This Malicious Email Detection project provides an excellent introduction to cybersecurity concepts while reinforcing fundamental Java programming skills. The single-file implementation keeps the project manageable for beginners while still delivering a functional security tool that demonstrates real-world threat detection principles.

The project balances simplicity with educational value, making it perfect for students who want to understand both programming concepts and basic cybersecurity without overwhelming complexity.