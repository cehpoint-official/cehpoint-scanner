import math


class CVSS3Calculator:
    def __init__(self):
        self.METRIC_VALUES = {
            'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
            'AC': {'L': 0.77, 'H': 0.44},
            'PR': {'N': 0.85, 'L': 0.62, 'H': 0.27},
            'UI': {'N': 0.85, 'R': 0.62},
            'S': {'U': None, 'C': None},
            'C': {'H': 0.56, 'L': 0.22, 'N': 0},
            'I': {'H': 0.56, 'L': 0.22, 'N': 0},
            'A': {'H': 0.56, 'L': 0.22, 'N': 0},
        }
        self.METRIC_NAMES = {
            'AV': 'Attack Vector', 'AC': 'Attack Complexity',
            'PR': 'Privileges Required', 'UI': 'User Interaction',
            'S': 'Scope', 'C': 'Confidentiality',
            'I': 'Integrity', 'A': 'Availability'
        }
        self.AV_CHOICES = {'N': 'Network', 'A': 'Adjacent', 'L': 'Local', 'P': 'Physical'}
        self.AC_CHOICES = {'L': 'Low', 'H': 'High'}
        self.PR_CHOICES = {'N': 'None', 'L': 'Low', 'H': 'High'}
        self.UI_CHOICES = {'N': 'None', 'R': 'Required'}
        self.S_CHOICES = {'U': 'Unchanged', 'C': 'Changed'}
        self.CIA_CHOICES = {'H': 'High', 'L': 'Low', 'N': 'None'}

    def calculate(self, av, ac, pr, ui, s, c, i, a):
        av_score = self.METRIC_VALUES['AV'][av]
        ac_score = self.METRIC_VALUES['AC'][ac]
        ui_score = self.METRIC_VALUES['UI'][ui]
        c_score = self.METRIC_VALUES['C'][c]
        i_score = self.METRIC_VALUES['I'][i]
        a_score = self.METRIC_VALUES['A'][a]

        if s == 'U':
            pr_score = self.METRIC_VALUES['PR'][pr]
            iss = 1 - ((1 - c_score) * (1 - i_score) * (1 - a_score))
            impact = 6.42 * iss
            exp = 8.22 * av_score * ac_score * pr_score * ui_score
        else:
            pr_score = 1.07 * (1 - self.METRIC_VALUES['PR'][pr]) if pr != 'N' else self.METRIC_VALUES['PR'][pr]
            iss = 1 - ((1 - c_score) * (1 - i_score) * (1 - a_score))
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
            exp = 8.22 * av_score * ac_score * pr_score * ui_score

        if impact <= 0:
            base = 0
        else:
            base = round(min(exp + impact, 10), 1)

        severity = self.severity_rating(base)
        vector = f'CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}'

        return {
            'score': base,
            'severity': severity,
            'vector': vector,
            'impact': round(impact, 2),
            'exploitability': round(exp, 2),
        }

    def severity_rating(self, score):
        if score == 0: return 'None'
        if score < 4: return 'Low'
        if score < 7: return 'Medium'
        if score < 9: return 'High'
        return 'Critical'

    def auto_score(self, vuln_type, is_remote=True, requires_auth=False):
        defaults = {
            'SQL Injection': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'},
            'XSS': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'C', 'c': 'L', 'i': 'L', 'a': 'N'},
            'Command Injection': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'},
            'LFI': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'SSRF': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'CSRF': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'IDOR': {'av': 'N', 'ac': 'L', 'pr': 'L', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'CORS': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'C', 'c': 'L', 'i': 'N', 'a': 'N'},
            'Sensitive Data Exposure': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'Broken Authentication': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'C', 'c': 'H', 'i': 'H', 'a': 'L'},
            'Security Misconfiguration': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'SSTI': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'},
            'Deserialization': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'},
            'NoSQL Injection': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'},
            'LDAP Injection': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'L'},
            'Open Port': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'L', 'i': 'N', 'a': 'N'},
            'Directory Listing': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'L', 'i': 'N', 'a': 'N'},
            'Hardcoded Secret': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'N'},
            'Insecure Crypto': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'XXE': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'H', 'i': 'L', 'a': 'N'},
            'Open Redirect': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'N', 'i': 'N', 'a': 'N'},
            'Mass Assignment': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'L'},
            'Insecure Session Management': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'Hardcoded Credentials': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'H', 'a': 'H'},
            'CRLF Injection': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'N', 'i': 'L', 'a': 'N'},
            'HTTP Request Smuggling': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'Clickjacking': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'N', 'i': 'L', 'a': 'N'},
            'JWT Weakness': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'C', 'c': 'H', 'i': 'L', 'a': 'N'},
            'CSV Injection': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'Weak TLS/SSL': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'Path Traversal': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'H', 'i': 'N', 'a': 'N'},
            'Prototype Pollution': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'Web Cache Poisoning': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'R', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
            'Server Side Request Forgery': {'av': 'N', 'ac': 'L', 'pr': 'N', 'ui': 'N', 's': 'U', 'c': 'L', 'i': 'L', 'a': 'N'},
        }

        params = defaults.get(vuln_type, defaults['Security Misconfiguration'])
        return self.calculate(
            av=params['av'], ac=params['ac'], pr=params['pr'],
            ui=params['ui'], s=params['s'],
            c=params['c'], i=params['i'], a=params['a']
        )


class RiskAssessment:
    LIKELIHOODS = ['Very Low', 'Low', 'Medium', 'High', 'Very High']
    IMPACTS = ['Very Low', 'Low', 'Medium', 'High', 'Very High']

    RISK_MATRIX = {
        ('Very High', 'Very High'): 'Critical', ('Very High', 'High'): 'Critical',
        ('Very High', 'Medium'): 'High', ('Very High', 'Low'): 'High', ('Very High', 'Very Low'): 'Medium',
        ('High', 'Very High'): 'Critical', ('High', 'High'): 'High', ('High', 'Medium'): 'High',
        ('High', 'Low'): 'Medium', ('High', 'Very Low'): 'Medium',
        ('Medium', 'Very High'): 'High', ('Medium', 'High'): 'High', ('Medium', 'Medium'): 'Medium',
        ('Medium', 'Low'): 'Medium', ('Medium', 'Very Low'): 'Low',
        ('Low', 'Very High'): 'High', ('Low', 'High'): 'Medium', ('Low', 'Medium'): 'Medium',
        ('Low', 'Low'): 'Low', ('Low', 'Very Low'): 'Low',
        ('Very Low', 'Very High'): 'Medium', ('Very Low', 'High'): 'Medium',
        ('Very Low', 'Medium'): 'Low', ('Very Low', 'Low'): 'Low', ('Very Low', 'Very Low'): 'Low',
    }

    @staticmethod
    def likelihood_from_cvss(cvss_score):
        if cvss_score >= 9: return 'Very High'
        if cvss_score >= 7: return 'High'
        if cvss_score >= 4: return 'Medium'
        if cvss_score >= 1: return 'Low'
        return 'Very Low'

    @staticmethod
    def impact_from_cvss(cvss_score):
        if cvss_score >= 9: return 'Very High'
        if cvss_score >= 7: return 'High'
        if cvss_score >= 4: return 'Medium'
        if cvss_score >= 1: return 'Low'
        return 'Very Low'

    @classmethod
    def assess(cls, cvss_score):
        likelihood = cls.likelihood_from_cvss(cvss_score)
        impact = cls.impact_from_cvss(cvss_score)
        risk = cls.RISK_MATRIX.get((likelihood, impact), 'Medium')
        return {'likelihood': likelihood, 'impact': impact, 'risk': risk}


BUSINESS_IMPACT = {
    'SQL Injection': 'Complete database compromise, data theft, regulatory fines up to $4M (GDPR), reputational damage, Ransomware entry point',
    'XSS': 'Account takeover, session hijacking, malware distribution, phishing campaigns, defacement',
    'Command Injection': 'Full server compromise, lateral movement, data exfiltration, ransomware deployment',
    'LFI/RFI': 'Source code disclosure, credential harvesting, RCE chaining, internal network scanning',
    'SSRF': 'Cloud metadata access (AWS/GCP/Azure), internal service compromise, pivot attacks',
    'CSRF': 'State-changing actions on behalf of users, fund transfers, password changes, data modification',
    'IDOR': 'Mass data breach of user records, PII exposure, horizontal/vertical privilege escalation',
    'CORS': 'Cross-origin data theft, API abuse on behalf of authenticated users',
    'Sensitive Data Exposure': 'PII breach, regulatory non-compliance (GDPR Art. 32, PCI-DSS Req. 3-4), identity theft',
    'Broken Authentication': 'Account takeover, credential stuffing attacks, brute force, session hijacking',
    'Security Misconfiguration': 'Further exploitation chain, data breach, compliance violations',
    'SSTI': 'RCE on server, full application takeover, data breach',
    'Deserialization': 'RCE, denial of service, authentication bypass, data tampering',
    'Insecure Crypto': 'Data decryption, man-in-the-middle, credential harvesting',
    'Hardcoded Secret': 'Full account compromise, infrastructure access, supply chain attack',
    'XXE': 'Internal file disclosure, SSRF pivot, denial of service, sensitive data exfiltration',
    'Open Redirect': 'Phishing campaigns, session token theft, malware distribution, reputational damage',
    'Mass Assignment': 'Privilege escalation, data tampering, unauthorized modification of protected attributes',
    'Insecure Session Management': 'Session hijacking, account takeover, replay attacks, credential theft',
    'Hardcoded Credentials': 'Full system compromise, lateral movement, persistent backdoor access',
    'CRLF Injection': 'Log injection, HTTP response splitting, cache poisoning, XSS chaining',
    'NoSQL Injection': 'Authentication bypass, data tampering, unauthorized data access, privilege escalation',
    'HTTP Request Smuggling': 'Cache poisoning, session hijacking, request bypassing WAF, account takeover',
    'Clickjacking': 'UI redressing, credential theft, sensitive action execution on behalf of user, data theft',
    'JWT Weakness': 'Authentication bypass, privilege escalation, account takeover, session forgery',
    'CSV Injection': 'Malware distribution via spreadsheet, data exfiltration, account compromise',
    'Weak TLS/SSL': 'Man-in-the-middle attack, data interception, credential harvesting, session hijacking',
    'Path Traversal': 'Unauthorized file access, source code disclosure, credential theft, RCE chaining',
    'Prototype Pollution': 'Denial of service, privilege escalation, remote code execution in JS runtimes',
    'Web Cache Poisoning': 'Serving malicious content to users, XSS chaining, session hijacking',
    'Server Side Request Forgery': 'Cloud metadata access (AWS/GCP/Azure), internal service compromise, pivot attacks',
}

REMEDIATION = {
    'SQL Injection': ['Use parameterized queries / prepared statements', 'Implement ORM with safe query builders',
        'Apply strict input validation and whitelisting', 'Use WAF as defense-in-depth',
        'Principle of least privilege on database accounts', 'Regular SQLi scanning in CI/CD pipeline'],
    'XSS': ['Implement Content Security Policy (CSP)', 'Use context-aware output encoding',
        'Apply HTML sanitization libraries (DOMPurify, OWASP Java Encoder)',
        'Set X-Content-Type-Options: nosniff', 'Use HttpOnly and Secure cookie flags',
        'Validate and sanitize all user inputs server-side'],
    'Command Injection': ['Never pass user input directly to system commands',
        'Use language-specific safe APIs instead of shell execution',
        'Implement strict command allowlist', 'Escape all shell arguments',
        'Run application with minimum required privileges'],
    'LFI/LFR': ['Disable allow_url_include in PHP', 'Use whitelist of allowed files',
        'Implement proper access controls', 'Validate file paths against directory traversal',
        'Use a chroot jail or container isolation'],
    'SSRF': ['Validate and sanitize all URL parameters', 'Use allowlist for outbound connections',
        'Disable unnecessary URL schemes (file://, dict://, gopher://)',
        'Implement network segmentation', 'Use SSRF-protected metadata service versions'],
    'CSRF': ['Use anti-CSRF tokens (synchronizer tokens)', 'Implement SameSite cookie attribute (Strict/Lax)',
        'Verify Origin and Referer headers', 'Use double-submit cookie pattern',
        'Require re-authentication for sensitive actions'],
    'IDOR': ['Implement proper authorization checks on every request',
        'Use UUIDs instead of sequential IDs', 'Apply Row-Level Security',
        'Use server-side session to determine user context, not request params'],
    'Broken Authentication': ['Implement account lockout after failed attempts',
        'Enforce strong password policy (min 12 chars, complexity)',
        'Implement MFA/2FA', 'Use secure password hashing (bcrypt/argon2)',
        'Set secure session cookies with proper timeout'],
    'Insecure Crypto': ['Use TLS 1.2+ with strong ciphers', 'Use bcrypt/argon2 for passwords',
        'Use AES-256-GCM for encryption', 'Never roll your own crypto',
        'Rotate keys regularly', 'Store secrets in vault solutions'],
    'Hardcoded Secrets': ['Use environment variables or vault solutions',
        'Implement secret scanning in CI/CD', 'Rotate exposed credentials immediately',
        'Use managed identity services where possible'],
    'XXE': ['Disable XML external entity processing in XML parsers',
        'Use less complex data formats like JSON', 'Validate and sanitize XML input',
        'Configure XML parsers to reject DTDs'],
    'Open Redirect': ['Use allowlist of valid redirect destinations',
        'Avoid user input in redirect URLs', 'Use relative URLs only',
        'Require user confirmation for external redirects'],
    'Mass Assignment': ['Use allowlist of mass-assignable attributes',
        'Implement DTOs/ViewModels instead of binding entities directly',
        'Use read-only properties for protected fields'],
    'Insecure Session Management': ['Set Secure and HttpOnly flags on cookies',
        'Use SameSite=Strict or SameSite=Lax', 'Implement short session timeouts',
        'Regenerate session ID after login'],
    'Hardcoded Credentials': ['Remove credentials from source code',
        'Use environment variables or secret vaults', 'Rotate all exposed credentials immediately',
        'Implement credential scanning in pre-commit hooks'],
    'CRLF Injection': ['Sanitize user input in HTTP headers',
        'Use dedicated header-setting functions', 'Encode CRLF characters',
        'Use allowlist for header values'],
    'NoSQL Injection': ['Use parameterized NoSQL queries', 'Validate and sanitize all user input',
        'Use ORM/ODM abstractions', 'Implement strict schema validation'],
    'HTTP Request Smuggling': ['Ensure consistent HTTP parsing between frontend and backend servers',
        'Disable HTTP keep-alive to backend servers', 'Use HTTP/2 which is immune to smuggling',
        'Validate Content-Length and Transfer-Encoding headers', 'Use a WAF with smuggling detection'],
    'Clickjacking': ['Set X-Frame-Options: DENY or SAMEORIGIN', 'Implement CSP frame-ancestors directive',
        'Use framebusting JavaScript', 'Add X-Content-Type-Options: nosniff', 'Avoid using frames for sensitive pages'],
    'JWT Weakness': ['Use strong signing algorithm (RS256/ES256)', 'Validate all claims (exp, aud, iss, nbf)',
        'Never trust the alg header — enforce algorithm allowlist', 'Set short token expiration (15-60 min)',
        'Use refresh tokens for long-lived sessions'],
    'CSV Injection': ['Sanitize cells starting with =, +, -, @ characters', 'Use CSV escaping with single quote prefix',
        'Validate uploaded file MIME types', 'Display CSV contents as text in UI'],
    'Weak TLS/SSL': ['Upgrade to TLS 1.2 minimum, disable TLS 1.0/1.1 and SSLv3',
        'Use strong cipher suites (ECDHE + AES-GCM)', 'Enable HSTS header', 'Use modern certificate with SHA-256',
        'Regularly test with SSL Labs'],
    'Path Traversal': ['Validate and sanitize all file path inputs', 'Use allowlist of allowed files/directories',
        'Use chroot jail or container isolation', 'Apply principle of least privilege on filesystem',
        'Use language-specific safe file APIs'],
    'Prototype Pollution': ['Freeze Object.prototype', 'Use Object.create(null) for maps',
        'Validate JSON input against schema', 'Use Map data structure instead of plain objects',
        'Sanitize nested merge/extend operations'],
    'Web Cache Poisoning': ['Use request-specific cache keys', 'Set Cache-Control: no-store on dynamic content',
        'Validate and sanitize all input used in response headers', 'Use Vary header properly',
        'Implement cache digests or request collapsing'],
    'Server Side Request Forgery': ['Implement allowlist for outbound URL destinations',
        'Disable unnecessary URL schemes (file://, gopher://, dict://)',
        'Use network segmentation to restrict outbound traffic',
        'Block access to cloud metadata endpoints (169.254.169.254)',
        'Use SSRF-protected metadata service versions'],
}

COMPLIANCE_MAP = {
    'SQL Injection': ['PCI-DSS 6.5.1', 'OWASP Top 10 A03', 'CWE-89', 'NIST SP 800-53 SI-10'],
    'XSS': ['PCI-DSS 6.5.7', 'OWASP Top 10 A03', 'CWE-79', 'NIST SP 800-53 SI-10'],
    'Command Injection': ['PCI-DSS 6.5.2', 'OWASP Top 10 A03', 'CWE-78', 'NIST SP 800-53 SI-10'],
    'LFI/RFI': ['PCI-DSS 6.5.4', 'OWASP Top 10 A01', 'CWE-22', 'NIST SP 800-53 AC-4'],
    'SSRF': ['OWASP Top 10 A10', 'CWE-918', 'NIST SP 800-53 SC-7'],
    'CSRF': ['PCI-DSS 6.5.9', 'OWASP Top 10 A01', 'CWE-352', 'NIST SP 800-53 AC-3'],
    'IDOR': ['PCI-DSS 7.1', 'OWASP Top 10 A01', 'CWE-639', 'NIST SP 800-53 AC-6'],
    'Broken Authentication': ['PCI-DSS 8.2', 'OWASP Top 10 A07', 'CWE-287', 'NIST SP 800-53 IA-2'],
    'Insecure Crypto': ['PCI-DSS 4.1', 'OWASP Top 10 A02', 'CWE-326', 'NIST SP 800-53 SC-13'],
    'Hardcoded Secrets': ['PCI-DSS 8.2', 'OWASP Top 10 A07', 'CWE-798', 'NIST SP 800-53 IA-5'],
    'Security Misconfiguration': ['PCI-DSS 2.2', 'OWASP Top 10 A05', 'CWE-16', 'NIST SP 800-53 CM-6'],
    'XXE': ['OWASP Top 10 A05', 'CWE-611', 'NIST SP 800-53 SI-10'],
    'Open Redirect': ['OWASP Top 10 A01', 'CWE-601', 'NIST SP 800-53 AC-4'],
    'Mass Assignment': ['OWASP Top 10 A01', 'CWE-915', 'NIST SP 800-53 AC-6'],
    'Insecure Session Management': ['OWASP Top 10 A07', 'CWE-539', 'PCI-DSS 6.5.10', 'NIST SP 800-53 AC-7'],
    'Hardcoded Credentials': ['PCI-DSS 8.2', 'OWASP Top 10 A07', 'CWE-798', 'NIST SP 800-53 IA-5'],
    'CRLF Injection': ['CWE-93', 'NIST SP 800-53 SI-10'],
    'NoSQL Injection': ['OWASP Top 10 A03', 'CWE-943', 'NIST SP 800-53 SI-10'],
    'HTTP Request Smuggling': ['OWASP Top 10 A05', 'CWE-444', 'NIST SP 800-53 SC-7', 'PCI-DSS 6.5.7'],
    'Clickjacking': ['OWASP Top 10 A05', 'CWE-1021', 'NIST SP 800-53 SI-10', 'PCI-DSS 6.5.7'],
    'JWT Weakness': ['OWASP Top 10 A07', 'CWE-287', 'NIST SP 800-53 IA-2', 'PCI-DSS 8.2'],
    'CSV Injection': ['OWASP Top 10 A03', 'CWE-1236', 'NIST SP 800-53 SI-10'],
    'Weak TLS/SSL': ['PCI-DSS 4.1', 'OWASP Top 10 A02', 'CWE-326', 'NIST SP 800-53 SC-8'],
    'Path Traversal': ['OWASP Top 10 A01', 'CWE-22', 'NIST SP 800-53 AC-4', 'PCI-DSS 6.5.4'],
    'Prototype Pollution': ['OWASP Top 10 A03', 'CWE-1321', 'NIST SP 800-53 SI-10'],
    'Web Cache Poisoning': ['OWASP Top 10 A05', 'CWE-644', 'NIST SP 800-53 SI-10'],
    'Server Side Request Forgery': ['OWASP Top 10 A10', 'CWE-918', 'NIST SP 800-53 SC-7'],
}
