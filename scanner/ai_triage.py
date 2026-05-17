"""AI-driven triage pass over the final findings list.

Run after every scanner has finished. The LLM is given the structured
findings array and asked to act as the senior reviewer:

1. Tag findings that are almost certainly false positives so the human
   reviewer can de-prioritise them.
2. Construct multi-vulnerability attack chains (e.g. SSRF -> AWS metadata
   -> IAM creds -> S3 read) so the report leads with business impact
   rather than a flat severity list.
3. Up-rank findings whose CVSS under-states the real risk in this
   target's context (e.g. an open redirect on an OAuth callback is a
   credential-theft primitive, not "Medium").

This is the only place AI is allowed to influence severity/verification,
and the change is always recorded transparently in the finding's
``ai_triage`` field so a human can audit every adjustment.
"""
from __future__ import annotations

import json

from core.ai_engine import SuperpowerAI


class AITriage:
    """Post-scan AI review of findings."""

    def __init__(self, findings: list[dict], target_url: str):
        self.findings = findings
        self.target_url = target_url
        self.ai = SuperpowerAI()
        self.attack_chains: list[dict] = []

    def run(self) -> dict:
        if not self.ai.is_available():
            return self._deterministic_triage()

        compact = [
            {
                'idx': i,
                'type': f.get('type'),
                'severity': f.get('severity'),
                'url': f.get('url'),
                'evidence': (f.get('evidence') or '')[:240],
                'verified': bool(f.get('verified')),
                'cvss': (f.get('cvss') or {}).get('score'),
            }
            for i, f in enumerate(self.findings[:80])
        ]

        prompt = (
            "You are a senior application-security reviewer auditing an automated "
            f"scan of {self.target_url}. Below is the findings array (JSON).\n\n"
            f"{json.dumps(compact, indent=2)}\n\n"
            "Respond with JSON ONLY of this shape:\n"
            '{\n'
            '  "false_positives": [<idx>, ...],  // indices that look like FP given context\n'
            '  "up_rank": [{"idx": <int>, "new_severity": "Critical|High|Medium|Low",'
            '   "reason": "<short>"}],\n'
            '  "down_rank": [{"idx": <int>, "new_severity": "...", "reason": "..."}],\n'
            '  "attack_chains": [\n'
            '    {"name":"<short>", "steps":[<idx>, <idx>, ...], '
            '"impact":"<sentence>", "severity":"Critical|High|Medium"}\n'
            '  ]\n'
            '}\n\n'
            "Rules:\n"
            "- Only flag a finding as false_positive if there is concrete evidence it is FP\n"
            "- Only up_rank when context (e.g. open redirect on OAuth callback) lifts the risk\n"
            "- Build attack_chains only when 2+ findings legitimately combine\n"
            "- Never lower severity for verified Critical findings"
        )

        result = self.ai._query_llm(prompt) or {}
        self._apply(result)
        return result

    # ------------------------------------------------------------------

    def _apply(self, plan: dict) -> None:
        # False-positive tagging
        for idx in plan.get('false_positives', []) or []:
            f = self._get(idx)
            if not f:
                continue
            if f.get('verified') and f.get('severity') in ('Critical',):
                continue  # never silently drop a verified critical
            f.setdefault('ai_triage', {})['false_positive'] = True
            f['ai_triage']['original_severity'] = f.get('severity')
            f['severity'] = 'Info'
            f['note'] = (f.get('note', '') + ' | AI-flagged as likely false positive').strip(' |')

        # Severity adjustments
        for adj in plan.get('up_rank', []) or []:
            self._apply_adjustment(adj, direction='up')
        for adj in plan.get('down_rank', []) or []:
            self._apply_adjustment(adj, direction='down')

        # Attack chains
        chains = plan.get('attack_chains', []) or []
        for ch in chains:
            steps = ch.get('steps', []) or []
            resolved = []
            for idx in steps:
                f = self._get(idx)
                if f:
                    resolved.append({
                        'type': f.get('type'),
                        'url': f.get('url'),
                        'severity': f.get('severity'),
                    })
            if len(resolved) >= 2:
                self.attack_chains.append({
                    'name': ch.get('name') or 'Multi-vuln attack chain',
                    'severity': ch.get('severity') or 'High',
                    'impact': ch.get('impact') or 'Chained exploitation amplifies impact',
                    'steps': resolved,
                })

    def _get(self, idx: int) -> dict | None:
        if not isinstance(idx, int) or idx < 0 or idx >= len(self.findings):
            return None
        return self.findings[idx]

    @staticmethod
    def _adjust(adj: dict, direction: str) -> None:
        pass  # see _apply_adjustment below

    def _apply_adjustment(self, adj: dict, direction: str) -> None:
        f = self._get(adj.get('idx'))
        if not f:
            return
        new_sev = adj.get('new_severity')
        if new_sev not in ('Critical', 'High', 'Medium', 'Low', 'Info'):
            return
        f.setdefault('ai_triage', {})['severity_change'] = {
            'from': f.get('severity'), 'to': new_sev,
            'direction': direction, 'reason': adj.get('reason', ''),
        }
        f['severity'] = new_sev

    # ------------------------------------------------------------------
    # Deterministic fallback when AI is unavailable
    # ------------------------------------------------------------------

    def _deterministic_triage(self) -> dict:
        """Without AI we still de-prioritise obvious low-value duplicates."""
        seen = {}
        false_positives = []
        for i, f in enumerate(self.findings):
            key = (f.get('type'), (f.get('url') or '').split('?')[0])
            if key in seen and not f.get('verified'):
                false_positives.append(i)
                f.setdefault('ai_triage', {})['false_positive'] = True
                f.setdefault('ai_triage', {})['reason'] = 'Duplicate of earlier identical finding'
                f['severity'] = 'Info'
            else:
                seen[key] = i
        return {'false_positives': false_positives, 'attack_chains': [], 'ai_source': 'deterministic'}
