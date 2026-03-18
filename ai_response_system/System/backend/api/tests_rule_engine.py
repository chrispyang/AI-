from django.test import TestCase

from api.analyzer.rule_engine import analyze_payload, analyze_payload_batch, rules_overview


class RuleEngineIntegrationTests(TestCase):
    def test_rules_overview_contains_builtin_scenarios(self):
        overview = rules_overview()
        self.assertGreaterEqual(overview["scenario_count"], 1)

    def test_shell_command_is_labeled(self):
        result = analyze_payload(
            {
                "source": "auditd",
                "event_type": "shell_command",
                "host": "linux-01",
                "process_name": "sh",
                "process_pid": 3002,
                "command_line": "sh -c whoami",
                "file_path": "/tmp/payload.sh",
            }
        ).to_dict()
        self.assertIn("PT10", result["matched_labels"])

    def test_repeated_network_events_are_compressed(self):
        result = analyze_payload_batch(
            [
                {
                    "source": "sysmon",
                    "event_type": "network_connect",
                    "host": "win-01",
                    "process_name": "powershell.exe",
                    "process_pid": 1001,
                    "dst_ip": "10.0.0.8",
                },
                {
                    "source": "sysmon",
                    "event_type": "network_connect",
                    "host": "win-01",
                    "process_name": "powershell.exe",
                    "process_pid": 1001,
                    "dst_ip": "10.0.0.8",
                },
            ]
        ).to_dict()
        self.assertEqual(result["compression_summary"]["network_num"], 2)
        self.assertEqual(result["compression_summary"]["delete_network_num"], 1)
