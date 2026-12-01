import unittest
import time
from call_firewall.modem import RealModem, MockModem

class TestModem(unittest.TestCase):
    def test_caller_id_parsing(self):
        modem = RealModem(port="TEST")
        captured_events = []

        def on_cid(num, name, raw):
            captured_events.append({"number": num, "name": name, "raw": raw})

        modem.on_caller_id = on_cid

        # Simulate modem lines arriving from serial buffer
        modem._process_modem_line("RING")
        modem._process_modem_line("DATE = 1003")
        modem._process_modem_line("TIME = 0930")
        modem._process_modem_line("NAME = TELEMARKETER ROBOCALL")
        modem._process_modem_line("NMBR = 8005551212")

        self.assertEqual(len(captured_events), 1)
        self.assertEqual(captured_events[0]["number"], "8005551212")
        self.assertEqual(captured_events[0]["name"], "TELEMARKETER ROBOCALL")

    def test_caller_id_nmbr_before_name(self):
        modem = RealModem(port="TEST", cid_flush_timeout=0.05)
        captured_events = []

        def on_cid(num, name, raw):
            captured_events.append({"number": num, "name": name, "raw": raw})

        modem.on_caller_id = on_cid

        # Standard Bellcore / AT+VCID=1 order: NMBR arrives before NAME
        modem._process_modem_line("RING")
        modem._process_modem_line("DATE = 1003")
        modem._process_modem_line("TIME = 0930")
        modem._process_modem_line("NMBR = 8005551212")
        self.assertEqual(len(captured_events), 0)

        modem._process_modem_line("NAME = POTENTIAL SPAM")
        self.assertEqual(len(captured_events), 1)
        self.assertEqual(captured_events[0]["number"], "8005551212")
        self.assertEqual(captured_events[0]["name"], "POTENTIAL SPAM")

        # Wait past flush timeout to ensure no duplicate firing
        time.sleep(0.08)
        self.assertEqual(len(captured_events), 1)

    def test_caller_id_nmbr_without_name_flushes_on_timeout(self):
        modem = RealModem(port="TEST", cid_flush_timeout=0.05)
        captured_events = []

        modem.on_caller_id = lambda num, name, raw: captured_events.append((num, name))

        modem._process_modem_line("RING")
        modem._process_modem_line("DATE = 1003")
        modem._process_modem_line("TIME = 0930")
        modem._process_modem_line("NMBR = 2125551234")

        time.sleep(0.12)
        self.assertEqual(captured_events, [("2125551234", "UNKNOWN")])

    def test_caller_id_quoted_values_and_no_cross_call_leak(self):
        modem = RealModem(port="TEST", cid_flush_timeout=0.05)
        captured_events = []
        modem.on_caller_id = lambda num, name, raw: captured_events.append((num, name))

        # Call 1: NMBR then quoted NAME
        modem._process_modem_line("RING")
        modem._process_modem_line('NMBR = "8005559999"')
        modem._process_modem_line('NAME = "CAR WARRANTY SPAM"')

        # Simulate call ending / next call arriving with only NMBR
        modem.active_call = None
        modem._process_modem_line("RING")
        modem._process_modem_line("NMBR = 2125550000")
        time.sleep(0.12)

        self.assertEqual(
            captured_events,
            [
                ("8005559999", "CAR WARRANTY SPAM"),
                ("2125550000", "UNKNOWN"),
            ],
        )

    def test_mock_modem_simulation(self):
        mock = MockModem()
        mock.start()
        self.assertEqual(mock.status, "SIMULATED")

        # Test AT command responses
        resp_ati = mock.send_at_command("ATI")
        self.assertIn("OK", resp_ati)

        # Test hangup
        start_t = time.time()
        res = mock.hangup(delay_sec=0.2)
        elapsed = time.time() - start_t
        self.assertTrue(res)
        self.assertGreaterEqual(elapsed, 0.18)

        mock.stop()
        self.assertEqual(mock.status, "DISCONNECTED")

if __name__ == "__main__":
    unittest.main()
