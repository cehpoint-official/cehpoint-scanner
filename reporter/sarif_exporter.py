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


class SARIFExporter:
    def export(self, findings, target_url):
        rules, results = self._build_rules_and_results(findings, target_url)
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
                    'results': results,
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

        for finding in findings or []:
            if not isinstance(finding, dict):
                continue

            vuln_type = finding.get('type') or 'Unknown'
            severity = finding.get('severity') or 'Info'
            description = finding.get('description') or ''
            cvss = finding.get('cvss') or {}
            evidence = finding.get('evidence') or ''
            line = finding.get('line')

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
                }

            level = SEVERITY_MAP.get(severity, 'none')
            message_text = description or f'{vuln_type} found on {target_url}'

            location = {
                'physicalLocation': {
                    'artifactLocation': {
                        'uri': target_url,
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
                'message': {
                    'text': message_text,
                },
                'level': level,
                'locations': [location],
                'properties': {},
            }

            props = {}
            props['severity'] = severity
            if isinstance(cvss, dict) and cvss.get('score') is not None:
                props['cvss'] = cvss['score']
            if evidence:
                props['evidence'] = evidence[:500]
            if props:
                result['properties'] = props

            results.append(result)

        return list(rule_map.values()), results
