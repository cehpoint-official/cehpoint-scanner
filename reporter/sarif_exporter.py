import json
import datetime

SEVERITY_MAP = {
    'Critical': 'error',
    'High': 'error',
    'Medium': 'warning',
    'Low': 'note',
    'Info': 'none',
}

SARIF_SCHEMA = 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json'
DRIVER_NAME = 'Cehpoint Enterprise Security Scanner'
DRIVER_VERSION = '4.3'
DRIVER_INFO_URI = 'https://cehpoint.com/enterprise-scanner'


REMEDIATION_FIXES = {
    'SQL Injection': {
        'description': 'Use parameterized queries / prepared statements',
        'fixString': 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\nps.setString(1, userId);',
    },
    'XSS': {
        'description': 'Apply context-sensitive output encoding',
        'fixString': 'String safe = Encode.forHtml(userInput);  // OWASP Java Encoder',
    },
    'SSRF': {
        'description': 'Implement URL allowlist validation',
        'fixString': 'if (!ALLOWED_HOSTS.contains(uri.getHost())) throw new SecurityException();',
    },
    'Command Injection': {
        'description': 'Use safe APIs instead of shell execution',
        'fixString': 'ProcessBuilder pb = new ProcessBuilder("ls", "-la", sanitizedPath);',
    },
    'Weak TLS': {
        'description': 'Upgrade to TLS 1.2+',
        'fixString': 'SSLContext ctx = SSLContext.getInstance("TLSv1.2");',
    },
    'Default Credentials': {
        'description': 'Change default credentials immediately',
        'fixString': 'password = SecureRandom.generateStrongPassword();\nuser.forcePasswordChange();',
    },
    'Broken Authentication': {
        'description': 'Implement MFA and password policy',
        'fixString': 'PasswordEncoder encoder = new BCryptPasswordEncoder();\nString hash = encoder.encode(rawPassword);',
    },
    'Insecure Crypto': {
        'description': 'Use modern cryptographic algorithms',
        'fixString': 'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");',
    },
    'XXE': {
        'description': 'Disable XML external entity processing',
        'fixString': 'DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
    },
    'Deserialization': {
        'description': 'Avoid unsafe deserialization of untrusted data',
        'fixString': 'ObjectMapper mapper = new ObjectMapper();\nSafeObject obj = mapper.readValue(input, SafeObject.class);',
    },
    'Clickjacking': {
        'description': 'Set X-Frame-Options header',
        'fixString': 'response.addHeader("X-Frame-Options", "DENY");',
    },
    'JWT Weakness': {
        'description': 'Use strong signing algorithms and validate claims',
        'fixString': 'Jwts.parserBuilder().setSigningKey(publicKey).build().parseClaimsJws(token);',
    },
    'CSRF': {
        'description': 'Implement anti-CSRF tokens',
        'fixString': '// Spring Security enables CSRF by default\n@EnableWebSecurity',
    },
    'IDOR': {
        'description': 'Implement authorization checks on every request',
        'fixString': '@PreAuthorize("#id == authentication.principal.id")\npublic User getUser(@PathVariable Long id)',
    },
}


class SARIFExporter:
    def export(self, findings, target_url):
        rules, results = self._build_rules_and_results(findings, target_url)
        scan_time = datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%dT%H:%M:%SZ')
        sarif = {
            '$schema': SARIF_SCHEMA,
            'version': '2.1.0',
            'runs': [
                {
                    'tool': {
                        'driver': {
                            'name': DRIVER_NAME,
                            'version': DRIVER_VERSION,
                            'informationUri': DRIVER_INFO_URI,
                            'rules': rules,
                        }
                    },
                    'invocations': [
                        {
                            'executionSuccessful': True,
                            'startTimeUtc': scan_time,
                            'endTimeUtc': scan_time,
                        }
                    ],
                    'artifacts': [
                        {
                            'location': {
                                'uri': target_url,
                            },
                            'description': {
                                'text': f'Scan target: {target_url}',
                            },
                        }
                    ],
                    'results': results,
                    'columnKind': 'utf16CodeUnits',
                    'properties': {
                        'scannerVersion': DRIVER_VERSION,
                        'generatedAt': scan_time,
                    },
                }
            ],
        }
        return sarif

    def export_to_file(self, findings, target_url, filepath):
        sarif = self.export(findings, target_url)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)

    def _build_rules_and_results(self, findings, target_url):
        rule_map = {}
        results = []
        scan_time = datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%dT%H:%M:%SZ')

        for finding in findings or []:
            if not isinstance(finding, dict):
                continue

            vuln_type = finding.get('type') or 'Unknown'
            severity = finding.get('severity') or 'Info'
            description = finding.get('description') or ''
            cvss = finding.get('cvss') or {}
            evidence = finding.get('evidence') or ''
            line = finding.get('line')
            remediation = finding.get('remediation', [])
            compliance = finding.get('compliance', [])

            rule_id = vuln_type.replace(' ', '-').replace('/', '-').upper()
            if rule_id not in rule_map:
                rule_map[rule_id] = {
                    'id': rule_id,
                    'name': vuln_type,
                    'shortDescription': {
                        'text': (description[:120] + '...') if len(description) > 120 else description,
                    },
                    'fullDescription': {
                        'text': description,
                    },
                    'defaultConfiguration': {
                        'level': SEVERITY_MAP.get(severity, 'none'),
                    },
                    'helpUri': f'https://cehpoint.com/rules/{rule_id.lower()}',
                    'properties': {
                        'tags': compliance,
                        'securitySeverity': severity,
                    },
                }

            level = SEVERITY_MAP.get(severity, 'none')
            message_text = description or f'{vuln_type} found on {target_url}'

            location = {
                'physicalLocation': {
                    'artifactLocation': {
                        'uri': target_url,
                        'index': 0,
                    },
                },
            }
            if line is not None:
                try:
                    location['physicalLocation']['region'] = {
                        'startLine': int(line),
                    }
                except (ValueError, TypeError):
                    pass

            result = {
                'ruleId': rule_id,
                'ruleIndex': list(rule_map.keys()).index(rule_id) if rule_id in rule_map else 0,
                'message': {
                    'text': message_text,
                },
                'level': level,
                'locations': [location],
                'provenance': {
                    'conversionSources': [
                        {
                            'name': vuln_type,
                            'description': f'Discovered during {vuln_type} scan',
                        }
                    ],
                    'firstDetectionTimeUtc': scan_time,
                    'lastDetectionTimeUtc': scan_time,
                    'toolConfiguration': {
                        'version': DRIVER_VERSION,
                    },
                },
                'baselineState': 'new',
                'properties': {},
            }

            props = {}
            props['severity'] = severity
            if isinstance(cvss, dict) and cvss.get('score') is not None:
                props['cvssScore'] = cvss['score']
                props['cvssVector'] = cvss.get('vector', '')
            if evidence:
                props['evidence'] = evidence[:500]
            if compliance:
                props['compliance'] = compliance
            if props:
                result['properties'] = props

            if evidence:
                thread_flow_locations = []
                for idx, line_content in enumerate(evidence.strip().split('\n')[:10]):
                    thread_flow_locations.append({
                        'location': {
                            'physicalLocation': {
                                'artifactLocation': {
                                    'uri': target_url,
                                    'index': 0,
                                },
                                'region': {
                                    'startLine': idx + 1,
                                },
                            },
                        },
                        'state': {
                            'evidence': line_content[:200],
                        },
                    })
                result['codeFlows'] = [
                    {
                        'message': {
                            'text': f'Evidence trace for {vuln_type}',
                        },
                        'threadFlows': [
                            {
                                'locations': thread_flow_locations,
                            }
                        ],
                    }
                ]

            fix_data = None
            for vtype, fix_info in REMEDIATION_FIXES.items():
                if vtype.lower() in vuln_type.lower() or vuln_type.lower() in vtype.lower():
                    fix_data = fix_info
                    break

            if fix_data:
                result['fixes'] = [
                    {
                        'description': {
                            'text': fix_data['description'],
                        },
                        'artifactChanges': [
                            {
                                'artifactLocation': {
                                    'uri': target_url,
                                    'index': 0,
                                },
                                'replacements': [
                                    {
                                        'deletedRegion': {
                                            'startLine': line or 1,
                                        },
                                        'insertedContent': {
                                            'text': fix_data['fixString'],
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]
            elif remediation:
                result['fixes'] = [
                    {
                        'description': {
                            'text': remediation[0][:200] if isinstance(remediation, list) else str(remediation)[:200],
                        },
                        'artifactChanges': [
                            {
                                'artifactLocation': {
                                    'uri': target_url,
                                    'index': 0,
                                },
                                'replacements': [
                                    {
                                        'deletedRegion': {
                                            'startLine': line or 1,
                                        },
                                        'insertedContent': {
                                            'text': '\n'.join(remediation[:3]) if isinstance(remediation, list) else str(remediation),
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]

            results.append(result)

        return list(rule_map.values()), results
