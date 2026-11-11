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
