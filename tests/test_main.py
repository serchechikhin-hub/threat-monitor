import unittest
import tempfile
import os
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from main import calculate_risk_score, classify_risk, parse_logs


class TestThreatMonitor(unittest.TestCase):
    def test_calculate_risk_score(self):
        score = calculate_risk_score(vt_malicious=8, cvss=9.8,
                                     event_count=5, max_event_count=10)
        self.assertAlmostEqual(score, 0.76, places=2)

    def test_classify_risk(self):
        self.assertEqual(classify_risk(0.1), 'низкий')
        self.assertEqual(classify_risk(0.4), 'средний')
        self.assertEqual(classify_risk(0.7), 'высокий')
        self.assertEqual(classify_risk(0.9), 'критический')

    def test_parse_logs(self):
        data = ("timestamp,src_ip,dest_ip,event_type,severity,dns_query,signature\n"
                "2025-01-01,1.1.1.1,2.2.2.2,alert,high,,ET MALWARE\n")
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv',
                                         delete=False, encoding='utf-8') as f:
            f.write(data)
            tmp_path = f.name
        try:
            df = parse_logs(tmp_path)
            self.assertEqual(len(df), 1)
            self.assertEqual(df.iloc[0]['src_ip'], '1.1.1.1')
        finally:
            os.unlink(tmp_path)

    def test_parse_logs_missing_file(self):
        df = parse_logs('nonexistent.csv')
        self.assertTrue(df.empty)
if __name__ == '__main__':
    unittest.main()
