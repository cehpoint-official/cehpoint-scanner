import pytest, sys, os, json, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from reporter.report_generator import ReportGenerator
from reporter.sarif_exporter import SARIFExporter

class TestSarifExporter:
    def test_export_basic(self, sample_findings, sample_target, tmp_path):
        exporter = SARIFExporter()
        result = exporter.export_to_file(sample_findings, sample_target, str(tmp_path / 'test.sarif'))
        assert result is None
        assert os.path.exists(tmp_path / 'test.sarif')
        with open(tmp_path / 'test.sarif') as f:
            data = json.load(f)
        assert data['$schema'] == 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json'
        assert data['version'] == '2.1.0'
        assert len(data['runs'][0]['results']) > 0
    
    def test_empty_findings(self, tmp_path):
        exporter = SARIFExporter()
        result = exporter.export_to_file([], 'https://example.com', str(tmp_path / 'empty.sarif'))
        assert result is None

class TestReportGenerator:
    def test_generate_html_basic(self, sample_findings, sample_target, tmp_path):
        gen = ReportGenerator(sample_target, sample_findings, {})
        result = gen.generate_html()
        assert result is not None
    
    def test_generate_csv_basic(self, sample_findings, sample_target, tmp_path):
        csv_path = tmp_path / 'test.csv'
        from reporter import _generate_csv
        csv_content = _generate_csv(sample_findings)
        with open(str(csv_path), 'w') as f:
            f.write(csv_content)
        assert os.path.exists(csv_path)
