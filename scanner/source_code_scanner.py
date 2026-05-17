import os
import re
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.helpers import safe_tpe
from core.cvss import CVSS3Calculator, BUSINESS_IMPACT, REMEDIATION, COMPLIANCE_MAP


cvss_calc = CVSS3Calculator()


SECRET_PATTERNS = {
    'AWS Access Key': (r'AKIA[0-9A-Z]{16}', 'AWS access keys grant programmatic access to AWS resources'),
    'AWS Secret Key': (r'(?i)aws[_-]?secret[_-]?access[_-]?key[\s]*[:=][\s]*["\'][A-Za-z0-9+/]{40}["\']', 'AWS secret key allows full API access'),
    'GitHub Token': (r'gh[ps]_[A-Za-z0-9]{36,}', 'GitHub tokens can access repositories and actions'),
    'GitHub Old Token': (r'(?<![A-Za-z0-9])[a-f0-9]{40}(?![A-Za-z0-9])', 'Potential GitHub token (40-char hex)'),
    'GitHub App Token': (r'(?i)ghu_[A-Za-z0-9]{36,}', 'GitHub App user token'),
    'GitHub Installation Token': (r'(?i)ghs_[A-Za-z0-9]{36,}', 'GitHub App installation access token'),
    'Slack Token': (r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}', 'Slack tokens grant chat API access'),
    'Slack Webhook': (r'https://hooks\.slack\.com/services/[A-Za-z0-9/]{40,}', 'Slack webhooks can post messages'),
    'Slack Bot Token': (r'xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}', 'Slack bot user token'),
    'Google API Key': (r'AIza[0-9A-Za-z\-_]{35}', 'Google API keys access Google Cloud services'),
    'Google OAuth': (r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com', 'OAuth client ID for Google services'),
    'Google Service Account': (r'[A-Za-z0-9_-]+@[A-Za-z0-9_-]+\.iam\.gserviceaccount\.com', 'Google Cloud service account email'),
    'Private Key': (r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', 'Private keys allow SSH/Crypto authentication'),
    'JWT Token': (r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', 'JWT tokens may contain sensitive claims'),
    'Heroku API': (r'[hH][eE][rR][oO][kK][uU].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}', 'Heroku API key grants platform access'),
    'Generic Password': (r'(?i)(password|passwd|pwd)\s*[=:]\s*["\'][^"\']{4,}["\']', 'Hardcoded password in source code'),
    'Generic API Key': (r'(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[=:]\s*["\'][A-Za-z0-9_\-]{8,}["\']', 'API key or secret hardcoded'),
    'Connection String': (r'(?i)(connectionstring|conn[_-]?str)\s*[=:]\s*["\'][^"\']+["\']', 'Database connection string exposed'),
    'MongoDB URI': (r'mongodb(?:\+srv)?://[^"\'\s]+', 'MongoDB connection URI with credentials'),
    'PostgreSQL URI': (r'postgres(?:ql)?://[^"\'\s]+:[^"\'\s]+@[^"\'\s]+', 'PostgreSQL connection with password'),
    'MySQL URI': (r'mysql://[^"\'\s]+:[^"\'\s]+@[^"\'\s]+', 'MySQL connection with password'),
    'Redis URI': (r'redis://[^"\'\s]*:[^"\'\s]*@[^"\'\s]+', 'Redis connection with password'),
    'Telegram Bot Token': (r'[0-9]{8,10}:[A-Za-z0-9_-]{35}', 'Telegram bot token grants message API access'),
    'Docker Password': (r'(?i)docker[_-]?password\s*[=:]\s*["\'][^"\']+["\']', 'Docker registry credentials'),
    'Stripe API Key': (r'(?i)sk_live_[0-9a-zA-Z]{24,}', 'Stripe live secret key - can process payments'),
    'Stripe Publishable Key': (r'(?i)pk_live_[0-9a-zA-Z]{24,}', 'Stripe live publishable key'),
    'Stripe Webhook Secret': (r'(?i)whsec_[A-Za-z0-9]{24,}', 'Stripe webhook signing secret'),
    'Twilio Token': (r'(?i)(twilio|account_sid|auth_token)\s*[=:]\s*["\'][A-Za-z0-9]{32,}["\']', 'Twilio API credentials'),
    'SendGrid API Key': (r'(?i)SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}', 'SendGrid API key - email service access'),
    'npm Token': (r'(?i)npm_[A-Za-z0-9]{36,}', 'npm access token - can publish packages'),
    'GitLab Token': (r'(?i)glpat-[A-Za-z0-9\-_]{20,}', 'GitLab personal access token'),
    'Discord Bot Token': (r'[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27}', 'Discord bot token - full API access'),
    'Firebase URL': (r'https://[A-Za-z0-9_-]+\.firebaseio\.com', 'Firebase database URL (may be unsecured)'),
    'Azure Key': (r'(?i)(azure|AZURE)_[A-Za-z0-9_]{10,40}["\']?\s*[:=]\s*["\'][A-Za-z0-9_/\+=]{20,}', 'Azure service credentials'),
    'Pypi Token': (r'(?i)pypi[A-Za-z0-9_-]{20,}', 'PyPI API token - can publish packages'),
    'SSH Key': (r'(?i)-----BEGIN .* PRIVATE KEY-----[\s\S]*?-----END .* PRIVATE KEY-----', 'SSH private key embedded in source'),
    'npmRC Auth': (r'(?i)_auth\s*=\s*[A-Za-z0-9+/]{20,}={0,2}', 'npm .npmrc auth token'),
    'Cloudflare Token': (r'(?i)CF[-_]?[A-Z][A-Za-z0-9_-]{20,}', 'Cloudflare API token - can modify DNS/settings'),
    'DigitalOcean Token': (r'(?i)dop_v1_[0-9a-f]{64}', 'DigitalOcean personal access token - full API access'),
    'Datadog API Key': (r'(?i)datadog[_-]?api[_-]?key["\']?\s*[:=]\s*["\'][0-9a-f]{32}["\']', 'Datadog API key - monitoring data access'),
    'Datadog App Key': (r'(?i)datadog[_-]?app[_-]?key["\']?\s*[:=]\s*["\'][0-9a-f]{40}["\']', 'Datadog application key'),
    'New Relic License Key': (r'(?i)newrelic[_-]?license[_-]?key["\']?\s*[:=]\s*["\'][0-9a-f]{40}["\']', 'New Relic license key - monitoring access'),
    'New Relic API Key': (r'(?i)NRAK-[A-Za-z0-9]{27}', 'New Relic personal API key'),
    'PagerDuty Token': (r'(?i)pagerduty[_-]?(api[_-]?)?token["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{20,}["\']', 'PagerDuty API token - incident management access'),
    'Mailgun API Key': (r'(?i)key-[0-9a-f]{32}', 'Mailgun API key - email service access'),
    'Mailchimp API Key': (r'(?i)[0-9a-f]{32}-us[0-9]{1,2}', 'Mailchimp API key - marketing/service access'),
    'HubSpot API Key': (r'(?i)pat-[A-Za-z0-9_-]{40,}', 'HubSpot private app access token'),
    'Shopify Secret': (r'(?i)shpss_[0-9a-f]{32}', 'Shopify shared secret - OAuth verification'),
    'Shopify Access Token': (r'(?i)shpat_[0-9a-f]{32}', 'Shopify access token - store API access'),
    'Square Access Token': (r'(?i)EAAA[A-Za-z0-9]{50,}', 'Square OAuth access token - payment API access'),
    'PayPal Secret': (r'(?i)E[A-Za-z0-9]{50,}', 'PayPal REST API secret key'),
    'Grafana API Key': (r'(?i)eyJrIjoi[A-Za-z0-9]{40,}', 'Grafana API key - dashboard access'),
    'SonarQube Token': (r'(?i)squ_[0-9a-f]{40}', 'SonarQube user token - code quality access'),
    'Terraform Token': (r'(?i)terraform[_-]?token["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-\.]{20,}["\']', 'Terraform Cloud/Enterprise token - infra access'),
    'Vault Token': (r'(?i)hvs\.[A-Za-z0-9_-]{32,}', 'HashiCorp Vault token - secrets management'),
    'Vault Root Token': (r'(?i)hvs\.[A-Za-z0-9_-]{100,}', 'HashiCorp Vault root token - unrestricted access'),
    'Rollbar Token': (r'(?i)rollbar[_-]?(access[_-]?)?token["\']?\s*[:=]\s*["\'][A-Za-z0-9]{32}["\']', 'Rollbar error tracking access token'),
    'Sentry Token': (r'(?i)sentry[_-]?(auth[_-]?)?token["\']?\s*[:=]\s*["\'][0-9a-f]{64}["\']', 'Sentry error tracking auth token'),
    'Sentry DSN': (r'https://[0-9a-f]{32}@[A-Za-z0-9_\.]+\.ingest\.sentry\.io/\d+', 'Sentry DSN - event ingestion endpoint'),
    'JFrog Token': (r'(?i)jfrog[_-]?token["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-]{64,}["\']', 'JFrog Artifactory access token'),
    'Docker Personal Access Token': (r'(?i)dckr_pat_[A-Za-z0-9_-]{30,}', 'Docker Hub personal access token'),
    'Netlify Token': (r'(?i)nfpt_[A-Za-z0-9]{40,}', 'Netlify personal access token - site deployment'),
    'Vercel Token': (r'(?i)[A-Za-z0-9]{24,}\.vercel\.(token|api)', 'Vercel deployment token'),
    'Kubernetes SA Token': (r'(?i)eyJhbGciOiJSUzI1NiIsImtpZCI6[A-Za-z0-9_\-]{100,}', 'Kubernetes ServiceAccount token - cluster access'),
    'Alibaba Cloud Key': (r'(?i)LTAI[A-Za-z0-9]{20}', 'Alibaba Cloud access key ID'),
    'Alibaba Cloud Secret': (r'(?i)alibaba[_-]?(secret|key)["\']?\s*[:=]\s*["\'][A-Za-z0-9]{30}["\']', 'Alibaba Cloud secret access key'),
    'OpenAI API Key': (r'(?i)sk-[A-Za-z0-9]{20,}', 'OpenAI API key - GPT/LLM access'),
    'OpenAI Org Key': (r'(?i)org-[A-Za-z0-9]{20,}', 'OpenAI organization ID'),
    'Anthropic API Key': (r'(?i)sk-ant-[A-Za-z0-9]{40,}', 'Anthropic Claude API key'),
    'Hugging Face Token': (r'(?i)hf_[A-Za-z0-9]{34,}', 'Hugging Face API token - model access'),
    'Cohere API Key': (r'(?i)cohere[_-]?api[_-]?key["\']?\s*[:=]\s*["\'][A-Za-z0-9]{40}["\']', 'Cohere API key - NLP service access'),
    'Mapbox Token': (r'(?i)pk\.[A-Za-z0-9]{60}\.[A-Za-z0-9]{40}', 'Mapbox API token - map service access'),
    'Contentful Token': (r'(?i)CFPAT-[A-Za-z0-9]{32}', 'Contentful personal access token'),
    'Algolia API Key': (r'(?i)algolia[_-]?api[_-]?key["\']?\s*[:=]\s*["\'][A-Za-z0-9]{32}["\']', 'Algolia search API key'),
    'Auth0 Token': (r'(?i)auth0[_-]?(api[_-]?)?token["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-]{40,}["\']', 'Auth0 management API token'),
    'Salesforce Token': (r'(?i)salesforce[_-]?token["\']?\s*[:=]\s*["\'][A-Za-z0-9]{32,}["\']', 'Salesforce access/refresh token'),
    'Zendesk Token': (r'(?i)zendesk[_-]?api[_-]?token["\']?\s*[:=]\s*["\'][A-Za-z0-9]{40,}["\']', 'Zendesk API token - support access'),
    'Confluent API Key': (r'(?i)confluent[_-]?api[_-]?key["\']?\s*[:=]\s*["\'][A-Za-z0-9]{16}["\']', 'Confluent Cloud API key'),
    'Confluent API Secret': (r'(?i)confluent[_-]?api[_-]?secret["\']?\s*[:=]\s*["\'][A-Za-z0-9/+=]{64}["\']', 'Confluent Cloud API secret'),
    'Snowflake Password': (r'(?i)snowflake[_-]?password["\']?\s*[:=]\s*["\'][^"\']+["\']', 'Snowflake database password'),
    'Snowflake Account': (r'(?i)snowflake[_-]?account["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-]+["\']', 'Snowflake account identifier'),
    'SumoLogic Token': (r'(?i)sumologic[_-]?(access[_-]?)?(key|token)["\']?\s*[:=]\s*["\'][A-Za-z0-9]{64}["\']', 'SumoLogic access token - log analytics'),
    'Elastic Cloud Key': (r'(?i)elastic[_-]?cloud[_-]?key["\']?\s*[:=]\s*["\'][A-Za-z0-9]{20,}["\']', 'Elastic Cloud API key'),
    'Logz.io Token': (r'(?i)logzio[_-]?token["\']?\s*[:=]\s*["\'][A-Za-z0-9]{32}["\']', 'Logz.io shipping token - log ingestion'),
    'GoCardless Token': (r'(?i)gocardless[_-]?token["\']?\s*[:=]\s*["\'][A-Za-z0-9]{40}["\']', 'GoCardless payment API token'),
    'ReCaptcha Key': (r'(?i)(recaptcha|g-recaptcha)[_-]?(site[_-]?key|secret[_-]?key)["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-]{40}["\']', 'Google reCAPTCHA key'),
    'Sauce Labs Token': (r'(?i)sauce[_-]?(access[_-]?)?key["\']?\s*[:=]\s*["\'][0-9a-f]{32}["\']', 'Sauce Labs access key - browser testing'),
    'BrowserStack Key': (r'(?i)browserstack[_-]?(access[_-]?)?key["\']?\s*[:=]\s*["\'][A-Za-z0-9]{20,}["\']', 'BrowserStack access key'),
}

VULN_PATTERNS = {
    'SQL Injection - Raw Query': (
        r'(?i)(execute_query|raw_query|db\.query|db\.execute|mysql_query|pg_query|sqlsrv_query)'
        r'\s*\(\s*["\'][^"\']*?\$?\w+\s*["\']?\s*[+.]\s*\w+',
        'Dynamic SQL query built with string concatenation. Use parameterized queries.',
        'SQL Injection', 'Critical'
    ),
    'SQL Injection - f-string': (
        r'(?i)(execute|query|select|insert|update|delete).*f["\'][^"\']*\{[^}]+\}',
        'SQL query using f-string interpolation. User input can break query structure.',
        'SQL Injection', 'Critical'
    ),
    'Command Injection - exec': (
        r'(?i)(os\.system|subprocess\.call|subprocess\.Popen|exec\s*\(|child_process\.exec|Runtime\.getRuntime\(\))'
        r'\s*\(.*?[\+\$].*?\)',
        'User input passed to OS command execution. Attacker can inject commands.',
        'Command Injection', 'Critical'
    ),
    'Command Injection - eval': (
        r'(?i)(eval|exec)\s*\(\s*["\'][^"\']*?\$?\w+',
        'Dynamic eval/exec usage. Can lead to RCE if user input is involved.',
        'Command Injection', 'Critical'
    ),
    'XSS - innerHTML': (
        r'(?i)\.innerHTML\s*=\s*\$?\w+',
        'Direct innerHTML assignment bypasses browser encoding. Use textContent instead.',
        'XSS', 'High'
    ),
    'XSS - dangerouslySetInnerHTML': (
        r'(?i)dangerouslySetInnerHTML\s*=',
        'React dangerouslySetInnerHTML bypasses XSS protection. Avoid if possible.',
        'XSS', 'High'
    ),
    'XSS - document.write': (
        r'(?i)document\.write\s*\(\s*\w+',
        'document.write with dynamic content can inject arbitrary HTML/JS.',
        'XSS', 'High'
    ),
    'Insecure Deserialization - pickle': (
        r'(?i)(pickle\.loads|cPickle\.loads|yaml\.load\s*\()',
        'Unsafe deserialization with pickle/yaml.load. Can execute arbitrary code.',
        'Insecure Deserialization', 'Critical'
    ),
    'Insecure Deserialization - unserialize': (
        r'(?i)(unserialize|json_decode\s*\(.*?true)',
        'PHP unserialize or json_decode with associative flag can be exploited.',
        'Insecure Deserialization', 'Critical'
    ),
    'Path Traversal': (
        r'(?i)(open|file_get_contents|readfile|include|require|file_put_contents)'
        r'\s*\(\s*["\'][^"\']*\$_\w+',
        'File operations with user-controlled paths. Can lead to path traversal.',
        'LFI/RFI', 'High'
    ),
    'Insecure Crypto - MD5': (
        r'(?i)(md5|sha1)\s*\(',
        'MD5/SHA1 are cryptographically broken. Use SHA-256 or bcrypt.',
        'Insecure Cryptography', 'Medium'
    ),
    'Insecure Crypto - ECB': (
        r'(?i)(AES\.new.*AES\.MODE_ECB|MCRYPT_RIJNDAEL.*ecb)',
        'AES-ECB mode is deterministic and pattern-repeating. Use GCM or CBC.',
        'Insecure Cryptography', 'High'
    ),
    'Insecure Crypto - Custom Crypto': (
        r'(?i)(xor\s*\(|rot13|base64_encode\s*\(|str_rot13)',
        'Custom/xor/base64-only encoding is NOT encryption. Use proper crypto.',
        'Insecure Cryptography', 'High'
    ),
    'NoSQL Injection': (
        r'(?i)(db\.find|db\.findOne|mongo\.collection|collection\.find)\s*\(\s*\{?.*\$_\w+',
        'User input directly in NoSQL query. Can bypass authentication.',
        'NoSQL Injection', 'Critical'
    ),
    'Weak Regex DoS': (
        r'(?i)(\^\(.\+\)\$\^\(.\+\)\$\^\(.\+\)\$|\(\.[^\)]*\)\+\$)',
        'Pattern contains nested quantifiers that can cause ReDoS (Regular Expression DoS).',
        'ReDoS', 'Medium'
    ),
    'Prototype Pollution': (
        r'(?i)(Object\.assign\s*\(.*\$|merge\s*\(.*\$|extend\s*\(.*\$)',
        'Unsafe object merge can lead to prototype pollution in JavaScript.',
        'Prototype Pollution', 'High'
    ),
    'Insecure CORS Config': (
        r'(?i)(Access-Control-Allow-Origin.*\*|allowOrigin\(\s*\*\s*\))',
        'Wildcard CORS origin. Allows any website to read API responses.',
        'CORS Misconfiguration', 'Medium'
    ),
    'Hardcoded Host/Port': (
        r'(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0)\s*[:\)]',
        'Hardcoded localhost/loopback addresses. Use configuration instead.',
        'Security Misconfiguration', 'Low'
    ),
    'Insecure Random': (
        r'(?i)(Math\.random|random\.randint|rand\s*\(|mt_rand)',
        'Use of predictable random number generator. Use cryptographically secure random.',
        'Insecure Randomness', 'Medium'
    ),
    'Debug Endpoint': (
        r'(?i)(app\.debug\s*=\s*True|debug=True|@app\.route.*debug)',
        'Debug mode enabled. Can expose sensitive information.',
        'Security Misconfiguration', 'Medium'
    ),
    'SQL Injection - Java/JDBC': (
        r'(?i)(Statement\.executeQuery|Statement\.executeUpdate)\s*\(\s*["\'][^"\']*\+',
        'JDBC statement with string concatenation. Use PreparedStatement.',
        'SQL Injection', 'Critical'
    ),
    'SSTI - Template Injection': (
        r'(?i)(render_template_string|Template\(|template\.render|\.render\().*\$?\w+',
        'Dynamic template rendering with user input. Server-Side Template Injection.',
        'SSTI', 'Critical'
    ),
    'LDAP Injection': (
        r'(?i)(ldap_search|ldap_list|ldap_read|ldap_bind)\s*\(.*\$_\w+',
        'User input in LDAP query. Can bypass authentication or enumerate entries.',
        'LDAP Injection', 'High'
    ),
    'XML External Entity (XXE)': (
        r'(?i)(simplexml_load_file|domxml|xml_parse|xml_parser_create)\s*\(.*\$_\w+',
        'XML parsing with user-controlled input. Can lead to XXE.',
        'XXE', 'High'
    ),
    'Open Redirect': (
        r'(?i)(header\s*\(\s*["\']Location:.*?\.\s*\$|redirect\s*\(.*?\$)',
        'User-controlled redirect target. Can be used for phishing.',
        'Open Redirect', 'Medium'
    ),
    'Mass Assignment': (
        r'(?i)(update_attributes|assign_attributes|fill\s*\(|Model::create\s*\(|\.save\s*\().*\$_\w+',
        'Mass assignment with user input. Can modify protected attributes.',
        'Mass Assignment', 'High'
    ),
    'Server-Side Request Forgery': (
        r'(?i)(file_get_contents|curl_exec|fsockopen|fopen)\s*\(.*\$_\w+',
        'User input used in URL/file fetch functions. SSRF risk.',
        'SSRF', 'High'
    ),
    'CRLF Injection': (
        r'(?i)(%0d|%0a|\\\\r\\\\n)\s*\.\s*\$_\w+',
        'CRLF sequences with user input in HTTP headers. Log injection risk.',
        'CRLF Injection', 'Medium'
    ),
    'Hardcoded Admin Credentials': (
        r'(?i)(admin.*password|root.*password).*["\'][^"\']{4,}["\']',
        'Hardcoded admin/root credentials in source code.',
        'Hardcoded Credentials', 'Critical'
    ),
    'Insufficient Logging': (
        r'(?i)(except\s*:\s*pass|except\s+Exception:\s*pass|//\s*todo.*log|#\s*todo.*log)',
        'Silent exception handling suppresses errors needed for audit logging.',
        'Security Misconfiguration', 'Low'
    ),
    'Insecure Session': (
        r'(?i)(session\.cookie_secure\s*=\s*False|session\.cookie_httponly\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False)',
        'Session cookie missing Secure/HttpOnly flags.',
        'Insecure Session Management', 'High'
    ),
    'SSRF - cURL in PHP': (
        r'(?i)(curl_exec|curl_setopt\s*\(.*?CURLOPT_URL).*\$_\w+',
        'User input in cURL URL. Server-Side Request Forgery risk.',
        'SSRF', 'High'
    ),
    'SSRF - Go http.Get': (
        r'(?i)(http\.Get|http\.Post|http\.Head)\s*\(.*?\w+',
        'User-controlled URL in HTTP request. SSRF risk.',
        'SSRF', 'High'
    ),
    'SSRF - Ruby open-uri': (
        r'(?i)(open\s*\(|URI\.parse|Net::HTTP\.get)\s*\(.*?\$?\w+',
        'User-controlled URI in open/Net::HTTP. SSRF risk.',
        'SSRF', 'High'
    ),
    'Insecure Deserialization - Java': (
        r'(?i)(ObjectInputStream\.readObject|readResolve|readExternal|XMLDecoder\.readObject)',
        'Java deserialization of untrusted data. Can lead to RCE.',
        'Insecure Deserialization', 'Critical'
    ),
    'Insecure Deserialization - Ruby': (
        r'(?i)(Marshal\.load|YAML\.load|YAML\.load_stream|Oj\.load\s*\(.*?\{)',
        'Unsafe Ruby deserialization. Marshal/YAML.load can execute arbitrary code.',
        'Insecure Deserialization', 'Critical'
    ),
    'Insecure Deserialization - Go': (
        r'(?i)(json\.Unmarshal|gob\.NewDecoder|encoding/gob|encoding/json)\s*\(.*io\.Reader',
        'Go deserialization from untrusted source.',
        'Insecure Deserialization', 'High'
    ),
    'Hardcoded JWT Secret': (
        r'(?i)(jwt[_-]?secret|JWT_SECRET|HS256_KEY|signing[_-]?key)\s*[=:]\s*["\'][A-Za-z0-9_\-]{4,}["\']',
        'Hardcoded JWT signing secret. Attacker can forge tokens.',
        'Hardcoded Credentials', 'Critical'
    ),
    'Weak TLS Configuration': (
        r'(?i)(ssl\.PROTOCOL_SSLv2|ssl\.PROTOCOL_SSLv3|SSLv23|TLSv1[_-]?1?[^0-9]|PROTOCOL_TLSv1[^1])',
        'Obsolete TLS version configured. Use TLS 1.2+.',
        'Weak Cryptography', 'High'
    ),
    'CSRF Protection Missing - Django': (
        r'(?i)(@csrf_exempt|csrf_protect\s*=\s*False|CsrfProtectionMiddleware.*disable|csrf_exempt\s*True)',
        'CSRF protection disabled on an endpoint. Vulnerable to cross-site request forgery.',
        'CSRF', 'High'
    ),
    'CSRF Protection Missing - Spring': (
        r'(?i)(\.csrf\(\)\.disable\(\)|csrf\.disable|CSRFGuard.*disabled)',
        'CSRF protection explicitly disabled in Spring Security.',
        'CSRF', 'High'
    ),
    'Insecure File Upload': (
        r'(?i)(request\.FILES|request\.files|req\.files|fileUpload|UploadedFile)\s*[.(].*?\.(save|write|upload)',
        'Unvalidated file upload may allow unrestricted file type upload.',
        'File Upload', 'High'
    ),
    'HTTP Parameter Pollution': (
        r'(?i)(request\.getParameterValues|req\.getParameterValues|params\[|request\.params)',
        'Multiple parameter values can be used for HTTP parameter pollution.',
        'HTTP Parameter Pollution', 'Medium'
    ),
    'Log Forging': (
        r'(?i)(logging\.info|log\.info|logger\.info|console\.log)\s*\(.*\$?\w+',
        'User input in log statements. Log forging/Log injection risk.',
        'Log Injection', 'Medium'
    ),
    'Race Condition - File Operations': (
        r'(?i)(os\.rename|os\.remove|shutil\.move|File\.delete|file_put_contents)\s*\(.*\$?\w+',
        'Race condition on file operations (TOCTOU). Use atomic operations.',
        'Race Condition', 'Medium'
    ),
    'Timing Attack - Password Compare': (
        r'(?i)(==\s*\w+.*password|strcmp\s*\(.*password|hash_equals|hmac\.compare_digest|secure_compare)',
        'Use constant-time comparison for secrets to prevent timing attacks.',
        'Timing Attack', 'Medium'
    ),
    'Insecure Cache - Sensitive Data': (
        r'(?i)(cache\.set|cache\.add|memcache|redis\.set|setex)\s*\(.*(password|secret|token|key|ssn|credit)',
        'Caching sensitive data. Can leak credentials in cache stores.',
        'Security Misconfiguration', 'High'
    ),
    'OpenAPI/Swagger Exposure': (
        r'(?i)(swagger|openapi|api[_-]?docs|@ApiOperation|@ApiParam)["\']?\s*[=:]\s*["\']/?(api|docs)',
        'API documentation endpoint exposed. May leak API structure.',
        'Information Disclosure', 'Low'
    ),
    'CORS Wildcard Origin': (
        r'(?i)(Access-Control-Allow-Origin.*\*|\.AllowCredentials\(\)|enableCors.*allowedOrigins.*\*)',
        'Wildcard CORS with credentials allows any website to read responses.',
        'CORS Misconfiguration', 'High'
    ),
    'Insecure Random - Java': (
        r'(?i)(new Random\(|Math\.random|ThreadLocalRandom|java\.util\.Random)',
        'Predictable random number generator for security contexts.',
        'Insecure Randomness', 'Medium'
    ),
}

FILE_EXTENSIONS = {
    '.py': 'Python', '.js': 'JavaScript', '.ts': 'TypeScript', '.tsx': 'TypeScript React',
    '.jsx': 'JavaScript React', '.java': 'Java', '.cs': 'C#', '.php': 'PHP',
    '.go': 'Go', '.rb': 'Ruby', '.swift': 'Swift', '.kt': 'Kotlin',
    '.yaml': 'YAML', '.yml': 'YAML', '.json': 'JSON', '.xml': 'XML',
    '.env': 'Environment', '.toml': 'TOML', '.ini': 'INI', '.cfg': 'Config',
    '.sh': 'Shell', '.bat': 'Batch', '.ps1': 'PowerShell',
    '.vue': 'Vue', '.svelte': 'Svelte', '.astro': 'Astro',
}

BINARY_EXTENSIONS = {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.woff', '.woff2',
                     '.ttf', '.eot', '.pdf', '.zip', '.tar', '.gz', '.bz2', '.exe',
                     '.dll', '.so', '.dylib', '.class', '.pyc', '.o', '.obj'}


class SourceCodeScanner:
    def __init__(self, scan_path, exclude_dirs=None):
        self.scan_path = os.path.abspath(scan_path)
        self.exclude_dirs = exclude_dirs or {'.git', '__pycache__', 'node_modules', '.venv',
                                             'venv', 'env', '.env', 'dist', 'build', '.next',
                                             '.nuxt', '.output', 'coverage', '.tox', '.eggs',
                                             'egg-info', '.mypy_cache', '.pytest_cache',
                                             '.terraform', '.serverless', 'vendor',
                                             'bower_components', '.idea', '.vscode',
                                             '.DS_Store', 'target', 'bin', 'obj'}
        self.findings = []
        self.files_scanned = 0
        self.lines_scanned = 0

    def scan(self):
        print(f"[*] Scanning source code in: {self.scan_path}")
        files = self._get_source_files()

        if not files:
            print("[!] No source code files found to scan")
            return self.findings

        print(f"[*] Found {len(files)} files to scan")

        with safe_tpe(max_workers=8) as executor:
            futures = {executor.submit(self._scan_file, f): f for f in files}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    pass

        print(f"[*] Scanned {self.files_scanned} files ({self.lines_scanned} lines)")
        print(f"[*] Found {len(self.findings)} potential issues")

        return self.findings

    def _get_source_files(self):
        files = []
        try:
            for root, dirs, filenames in os.walk(self.scan_path):
                dirs[:] = [d for d in dirs if d not in self.exclude_dirs and not d.startswith('.')]
                for f in filenames:
                    ext = os.path.splitext(f)[1].lower()
                    if ext in FILE_EXTENSIONS or ext in BINARY_EXTENSIONS:
                        full_path = os.path.join(root, f)
                        if ext not in BINARY_EXTENSIONS:
                            files.append(full_path)
                        self.files_scanned += 1
        except Exception as e:
            print(f"[!] Error walking directory: {e}")
        return files

    def _scan_file(self, filepath):
        try:
            relative_path = os.path.relpath(filepath, self.scan_path)
            lang = FILE_EXTENSIONS.get(os.path.splitext(filepath)[1].lower(), 'Unknown')
            encoding = self._detect_encoding(filepath)

            with open(filepath, 'r', encoding=encoding, errors='ignore') as f:
                content = f.read()

            lines = content.split('\n')
            self.lines_scanned += len(lines)

            self._check_secrets(content, relative_path, lang)
            self._check_vulns(content, relative_path, lang)

        except Exception as e:
            pass

    def _detect_encoding(self, filepath):
        try:
            with open(filepath, 'rb') as f:
                raw = f.read(4096)
            if raw.startswith(b'\xef\xbb\xbf'):
                return 'utf-8-sig'
            import codecs
            for enc in ['utf-8', 'latin-1', 'cp1252', 'iso-8859-1']:
                try:
                    raw.decode(enc)
                    return enc
                except:
                    continue
        except:
            pass
        return 'utf-8'

    def _check_secrets(self, content, filepath, lang):
        for secret_type, (pattern, description) in SECRET_PATTERNS.items():
            for match in re.finditer(pattern, content):
                start_line = content[:match.start()].count('\n') + 1
                value = match.group()
                if len(value) > 100:
                    value = value[:100] + '...'
                if self._is_likely_false_positive(value, filepath):
                    continue

                self._add_code_finding(
                    vuln_type=f'Hardcoded {secret_type}',
                    severity='Critical',
                    file=filepath,
                    line=start_line,
                    lang=lang,
                    description=description,
                    evidence=value,
                )
                break

    def _check_vulns(self, content, filepath, lang):
        for vuln_name, (pattern, description, owasp_type, severity) in VULN_PATTERNS.items():
            for match in re.finditer(pattern, content):
                start_line = content[:match.start()].count('\n') + 1
                code_snippet = self._get_code_context(lines=content.split('\n'), line_num=start_line)

                self._add_code_finding(
                    vuln_type=vuln_name,
                    severity=severity,
                    file=filepath,
                    line=start_line,
                    lang=lang,
                    description=description,
                    evidence=code_snippet,
                )
                break

    def _get_code_context(self, lines, line_num, context=2):
        start = max(0, line_num - context - 1)
        end = min(len(lines), line_num + context)
        result = []
        for i in range(start, end):
            prefix = '>>>' if i == line_num - 1 else '   '
            result.append(f'{prefix} {i+1}: {lines[i][:150]}')
        return '\n'.join(result)

    def _is_likely_false_positive(self, value, filepath):
        fp_indicators = ['example', 'your-', 'XXXXXXXX', 'placeholder', 'TODO',
                         'sample', 'test_key', 'dummy', 'fake', 'changeme', '<YOUR']
        for indicator in fp_indicators:
            if indicator.lower() in value.lower():
                return True
        if filepath.endswith('.md') or filepath.endswith('.rst') or filepath.endswith('.txt'):
            return True
        if filepath.endswith('.json'):
            if 'package.json' in filepath or 'composer.json' in filepath:
                return True
        return False

    def _add_code_finding(self, vuln_type, severity, file, line, lang, description, evidence):
        remediations = REMEDIATION.get(vuln_type.split('-')[0].strip(), REMEDIATION.get(
            next((k for k in REMEDIATION if k in vuln_type), 'Security Misconfiguration'),
            ['Review and fix the vulnerability', 'Implement proper security controls']))
        compliance = COMPLIANCE_MAP.get(
            next((k for k in COMPLIANCE_MAP if k in vuln_type), 'Security Misconfiguration'),
            ['OWASP Top 10'])

        cvss = cvss_calc.auto_score(
            next((k for k in
                  ['SQL Injection', 'XSS', 'Command Injection', 'LFI/RFI', 'SSRF', 'CSRF',
                   'IDOR', 'Insecure Deserialization', 'Hardcoded Secret', 'Insecure Cryptography',
                   'Security Misconfiguration']
                  if k in vuln_type), 'Security Misconfiguration'))

        finding = {
            'type': vuln_type,
            'severity': severity,
            'url': file,
            'line': line,
            'language': lang,
            'description': description,
            'evidence': evidence[:500],
            'cvss': cvss,
            'remediation': remediations,
            'compliance': compliance,
            'category': 'source_code',
            'methodology': ['OWASP Top 10', 'OWASP ASVS', 'NIST SP 800-115', 'PTES'],
        }
        self.findings.append(finding)

    def generate_sarif_output(self):
        sarif = {
            '$schema': 'https://raw.githubusercontent.com/oasis-tcs/openc2-schema/master/sarif/sarif-2-1-0.json',
            'version': '2.1.0',
            'runs': [{
                'tool': {
                    'driver': {
                        'name': 'AutoPentestAI',
                        'version': '1.0',
                        'informationUri': 'https://github.com/autopentestai',
                    }
                },
                'results': [],
            }]
        }
        for f in self.findings:
            result = {
                'ruleId': f['type'],
                'level': f.get('severity', 'warning').lower(),
                'message': {'text': f['description']},
                'locations': [{
                    'physicalLocation': {
                        'artifactLocation': {'uri': f['url']},
                        'region': {'startLine': f.get('line', 0)},
                    }
                }],
                'properties': {
                    'cvss_score': f.get('cvss', {}).get('score', 0),
                    'severity': f.get('severity', ''),
                    'remediation': f.get('remediation', []),
                    'compliance': f.get('compliance', []),
                }
            }
            sarif['runs'][0]['results'].append(result)
        return json.dumps(sarif, indent=2)
