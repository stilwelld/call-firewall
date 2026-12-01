"""
USB Phone Modem Driver and Caller ID Interface for PiCallFirewall.
Supports hardware serial modems (Conexant CX93001, USR, Dell, etc.)
and includes a MockModem simulator for development and rule testing.
"""

import re
import time
import queue
import logging
import threading
from typing import Optional, Callable, Dict, Any, List

try:
    import serial
    import serial.tools.list_ports
except ImportError:
    serial = None

logger = logging.getLogger("call_firewall.modem")


def auto_detect_modem_port() -> Optional[str]:
    """
    Scans available system serial ports and identifies USB telephone modems.
    Detects Linux /dev/ttyACM*, /dev/ttyUSB*, and macOS /dev/cu.usbmodem*.
    """
    if not serial:
        return None

    ports = list(serial.tools.list_ports.comports())
    candidates = []

    for p in ports:
        device = p.device.lower()
        desc = (p.description or "").lower()
        hwid = (p.hwid or "").lower()

        # Check Linux CDC-ACM and USB-Serial modem ports
        is_modem_name = any(x in device for x in ("ttyacm", "ttyusb", "cu.usbmodem", "cu.usbserial"))
        is_modem_desc = any(x in desc for x in ("modem", "communication", "cx93001", "cdc acm", "serial"))

        # Known USB Vendor IDs for dial-up modems (0572: Conexant, 04b4: Cypress, etc.)
        is_known_vid = any(vid in hwid for vid in ("0572:", "04b4:", "0403:", "10c4:"))

        score = 0
        if is_modem_name:
            score += 2
        if is_modem_desc:
            score += 3
        if is_known_vid:
            score += 4

        if score > 0:
            candidates.append((score, p.device))

    if candidates:
        candidates.sort(key=lambda x: x[0], reverse=True)
        chosen = candidates[0][1]
        logger.info(f"Auto-detected USB phone modem port: {chosen}")
        return chosen

    return None


class BaseModem:
    """Abstract base class for physical and simulated modems."""

    def __init__(self):
        self.status: str = "DISCONNECTED"  # CONNECTED, CONNECTING, DISCONNECTED, ERROR, SIMULATED
        self.is_off_hook: bool = False
        self.port_name: str = "NONE"
        self.active_call: Optional[Dict[str, Any]] = None

        # Event Callbacks
        self.on_ring: Optional[Callable[[int], None]] = None
        self.on_caller_id: Optional[Callable[[str, str, str], None]] = None
        self.on_call_ended: Optional[Callable[[Dict[str, Any]], None]] = None
        self.on_status_change: Optional[Callable[[str, str], None]] = None
        self.on_raw_log: Optional[Callable[[str], None]] = None

    def start(self):
        raise NotImplementedError

    def stop(self):
        raise NotImplementedError

    def hangup(self, delay_sec: float = 0.8) -> bool:
        raise NotImplementedError

    def send_at_command(self, cmd: str, timeout: float = 2.0) -> str:
        raise NotImplementedError


class RealModem(BaseModem):
    """
    Driver for real USB 56K Voice/Fax/Data Modems connected via USB/Serial.
    Handles auto-reconnect, Bellcore/ETSI Caller ID parsing, and line pickup/drop.
    """

    def __init__(self, port: str = "AUTO", baudrate: int = 115200, cid_command: str = "AT+VCID=1",
                 cid_flush_timeout: float = 0.25):
        super().__init__()
        self.target_port = port
        self.baudrate = baudrate
        self.cid_command = cid_command
        self.cid_flush_timeout = cid_flush_timeout
        self.serial_conn: Optional[serial.Serial] = None

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._cmd_lock = threading.Lock()
        self._response_queue: queue.Queue = queue.Queue()

        # Caller ID aggregation state
        self._cid_lock = threading.Lock()
        self._cid_buffer: Dict[str, str] = {}
        self._cid_raw_lines: List[str] = []
        self._cid_timer: Optional[threading.Timer] = None
        self._ring_count: int = 0
        self._last_ring_time: float = 0.0

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run_loop, name="ModemThread", daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        with self._cid_lock:
            self._cancel_cid_timer()
            self._cid_buffer.clear()
            self._cid_raw_lines.clear()
        self._close_serial()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._set_status("DISCONNECTED", "Modem stopped by user")

    def _set_status(self, status: str, detail: str = ""):
        self.status = status
        logger.info(f"Modem status changed to: {status} ({detail})")
        if self.on_status_change:
            try:
                self.on_status_change(status, detail)
            except Exception as e:
                logger.error(f"Error in on_status_change callback: {e}")

    def _log_raw(self, line: str):
        if self.on_raw_log:
            try:
                self.on_raw_log(line)
            except Exception:
                pass

    def _resolve_port(self) -> Optional[str]:
        if self.target_port == "AUTO":
            detected = auto_detect_modem_port()
            return detected
        return self.target_port

    def _open_and_init_modem(self) -> bool:
        if not serial:
            logger.error("pyserial module not available!")
            self._set_status("ERROR", "pyserial not installed")
            return False

        port = self._resolve_port()
        if not port:
            self._set_status("DISCONNECTED", "No USB modem detected on ports")
            return False

        self.port_name = port
        self._set_status("CONNECTING", f"Opening {port} at {self.baudrate} baud")

        try:
            self.serial_conn = serial.Serial(
                port=port,
                baudrate=self.baudrate,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                timeout=1.0,
                xonxoff=False,
                rtscts=False
            )
            # Reset buffers
            self.serial_conn.reset_input_buffer()
            self.serial_conn.reset_output_buffer()

            time.sleep(0.5)

            # Initialize Modem with AT commands
            logger.info("Initializing modem AT settings...")

            # Soft reset & echo off
            self._send_raw_cmd("ATZ\r")
            time.sleep(0.5)
            self._send_raw_cmd("ATE0\r")  # Echo off
            time.sleep(0.2)

            # Enable Caller ID: Try configured command first, then standard fallbacks
            cid_candidates = [self.cid_command, "AT+VCID=1", "AT#CID=1", "AT+VCID=2", "AT%CCID=1"]
            cid_enabled = False

            for cmd in cid_candidates:
                if not cmd:
                    continue
                resp = self._send_raw_cmd(f"{cmd}\r", timeout=1.0)
                if "OK" in resp:
                    logger.info(f"Caller ID enabled successfully with command: {cmd}")
                    cid_enabled = True
                    break
                else:
                    logger.debug(f"Command {cmd} returned: {resp.strip()}")

            if not cid_enabled:
                logger.warning("Could not verify Caller ID command response with OK, will still listen for CID tags")

            self._set_status("CONNECTED", f"Ready on {port}")
            return True

        except Exception as e:
            logger.error(f"Failed to open modem on {port}: {e}")
            self._close_serial()
            self._set_status("ERROR", str(e))
            return False

    def _close_serial(self):
        if self.serial_conn:
            try:
                self.serial_conn.close()
            except Exception:
                pass
            self.serial_conn = None

    def _send_raw_cmd(self, cmd_str: str, timeout: float = 1.5) -> str:
        """Sends an AT command directly and captures immediate output."""
        if not self.serial_conn or not self.serial_conn.is_open:
            return "ERROR: Not connected"

        with self._cmd_lock:
            try:
                self._log_raw(f">>> {cmd_str.strip()}")
                self.serial_conn.write(cmd_str.encode("ascii", errors="ignore"))
                self.serial_conn.flush()

                start = time.time()
                lines = []
                while time.time() - start < timeout:
                    if self.serial_conn.in_waiting:
                        chunk = self.serial_conn.readline().decode("latin-1", errors="ignore")
                        if chunk:
                            lines.append(chunk.strip())
                            if "OK" in chunk or "ERROR" in chunk:
                                break
                    else:
                        time.sleep(0.05)
                resp = "\n".join(lines)
                self._log_raw(f"<<< {resp}")
                return resp
            except Exception as e:
                logger.error(f"Error sending AT command '{cmd_str}': {e}")
                return f"ERROR: {e}"

    def send_at_command(self, cmd: str, timeout: float = 2.0) -> str:
        """Public thread-safe method to send an AT command from UI or CLI."""
        cmd_clean = cmd.strip()
        if not cmd_clean.startswith("AT") and not cmd_clean.startswith("at"):
            cmd_clean = "AT" + cmd_clean
        return self._send_raw_cmd(f"{cmd_clean}\r", timeout=timeout)

    def hangup(self, delay_sec: float = 0.8) -> bool:
        """
        Picks up the line (off-hook) to immediately terminate ringing,
        waits briefly for telco switch tear-down, then drops the line (on-hook).
        """
        logger.info(f"Executing Spam Call Block: Pick up and drop (delay: {delay_sec}s)...")
        self.is_off_hook = True

        with self._cmd_lock:
            try:
                # 1. Take off-hook
                self._log_raw(">>> ATH1 (Off-Hook / Answer)")
                self.serial_conn.write(b"ATH1\r")
                self.serial_conn.flush()
                time.sleep(delay_sec)

                # 2. Return on-hook
                self._log_raw(">>> ATH0 (On-Hook / Hangup)")
                self.serial_conn.write(b"ATH0\r")
                self.serial_conn.flush()
                time.sleep(0.3)
                self.is_off_hook = False
                logger.info("Call successfully terminated (Hung up).")
                return True
            except Exception as e:
                logger.error(f"Error during hangup sequence: {e}")
                self.is_off_hook = False
                return False

    def _run_loop(self):
        """Main background thread monitoring the modem serial stream."""
        while self._running:
            if not self.serial_conn or not self.serial_conn.is_open:
                success = self._open_and_init_modem()
                if not success:
                    # Retry in 5 seconds
                    time.sleep(5.0)
                    continue

            try:
                # Check for ring timeout (if ringing stopped without hangup)
                if self.active_call and (time.time() - self._last_ring_time > 8.0):
                    logger.info("Call ringing ceased (caller stopped calling or answered elsewhere)")
                    self._dispatch_cid_buffer()
                    if self.on_call_ended:
                        try:
                            self.on_call_ended(self.active_call)
                        except Exception as e:
                            logger.error(f"Error in on_call_ended: {e}")
                    self.active_call = None
                    self._ring_count = 0
                    with self._cid_lock:
                        self._cancel_cid_timer()
                        self._cid_buffer.clear()
                        self._cid_raw_lines.clear()

                if self.serial_conn.in_waiting:
                    raw_line = self.serial_conn.readline().decode("latin-1", errors="ignore").strip()
                    if raw_line:
                        self._log_raw(f"<<< {raw_line}")
                        self._process_modem_line(raw_line)
                else:
                    time.sleep(0.05)

            except serial.SerialException as se:
                logger.warning(f"Serial communication lost: {se}")
                self._close_serial()
                self._set_status("DISCONNECTED", str(se))
                time.sleep(3.0)
            except Exception as ex:
                logger.error(f"Unexpected error in modem loop: {ex}")
                time.sleep(1.0)

    def _cancel_cid_timer(self):
        """Cancel any pending Caller ID flush timer. Caller must hold _cid_lock."""
        if self._cid_timer is not None:
            self._cid_timer.cancel()
            self._cid_timer = None

    def _schedule_cid_flush(self):
        """Schedule delayed flush so single-tag packets (e.g. NMBR without NAME) still fire. Caller must hold _cid_lock."""
        self._cancel_cid_timer()
        timer = threading.Timer(self.cid_flush_timeout, self._dispatch_cid_buffer)
        timer.daemon = True
        self._cid_timer = timer
        timer.start()

    @staticmethod
    def _clean_cid_value(raw_val: str) -> str:
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1].strip()
        return val

    def _dispatch_cid_buffer(self):
        """Flush buffered Caller ID fields and invoke on_caller_id outside the lock."""
        with self._cid_lock:
            self._cancel_cid_timer()
            if "NMBR" not in self._cid_buffer and "NAME" not in self._cid_buffer:
                return

            number = self._cid_buffer.get("NMBR") or "UNKNOWN"
            name = self._cid_buffer.get("NAME") or "UNKNOWN"

            if self.active_call:
                raw_str = "\n".join(self.active_call["raw"])
                self.active_call["number"] = number
                self.active_call["name"] = name
            else:
                raw_str = "\n".join(self._cid_raw_lines)

            self._cid_buffer.clear()
            self._cid_raw_lines.clear()

        logger.info(f"Triggering Firewall Evaluation for: [{number}] '{name}'")
        if self.on_caller_id:
            try:
                self.on_caller_id(number, name, raw_str)
            except Exception as e:
                logger.error(f"Error in on_caller_id callback: {e}")

    def _process_modem_line(self, line: str):
        """Parses individual lines from modem (RING, DATE, TIME, NMBR, NAME)."""
        upper = line.upper().strip()

        # 1. Ring indicator
        if upper == "RING":
            # Flush any pending partial CID packet before advancing ring state
            self._dispatch_cid_buffer()

            self._ring_count += 1
            self._last_ring_time = time.time()
            if not self.active_call:
                self.active_call = {
                    "start_time": time.time(),
                    "rings": self._ring_count,
                    "number": "UNKNOWN",
                    "name": "UNKNOWN",
                    "raw": []
                }
            else:
                self.active_call["rings"] = self._ring_count

            logger.info(f"Incoming call: RING #{self._ring_count}")
            if self.on_ring:
                try:
                    self.on_ring(self._ring_count)
                except Exception as e:
                    logger.error(f"Error in on_ring callback: {e}")
            return

        if self.active_call:
            self.active_call["raw"].append(line)

        # 2. Caller ID tags parsing
        # Standard formatted: DATE = 1003, TIME = 0930, NMBR = 8005551212, NAME = TELEMARKETER
        m_nmbr = re.search(r'^(?:NMBR|NUMBER|CALLER[\s_]*NUMBER)\s*[:=]\s*(.*)$', line, re.IGNORECASE)
        m_name = re.search(r'^(?:NAME|CALLER[\s_]*NAME)\s*[:=]\s*(.*)$', line, re.IGNORECASE)
        m_date = re.search(r'^DATE\s*[:=]\s*(.*)$', line, re.IGNORECASE)
        m_time = re.search(r'^TIME\s*[:=]\s*(.*)$', line, re.IGNORECASE)

        should_dispatch_now = False
        with self._cid_lock:
            self._cid_raw_lines.append(line)

            if m_nmbr:
                num_val = self._clean_cid_value(m_nmbr.group(1))
                self._cid_buffer["NMBR"] = num_val
                logger.info(f"Extracted Caller ID Number: {num_val}")

            if m_name:
                name_val = self._clean_cid_value(m_name.group(1))
                self._cid_buffer["NAME"] = name_val
                logger.info(f"Extracted Caller ID Name: {name_val}")

            if m_date:
                self._cid_buffer["DATE"] = self._clean_cid_value(m_date.group(1))
            if m_time:
                self._cid_buffer["TIME"] = self._clean_cid_value(m_time.group(1))

            # Dispatch immediately once both NMBR and NAME are present (in either order);
            # otherwise wait briefly for the second tag in case NMBR arrived before NAME.
            if "NMBR" in self._cid_buffer and "NAME" in self._cid_buffer:
                self._cancel_cid_timer()
                should_dispatch_now = True
            elif "NMBR" in self._cid_buffer or "NAME" in self._cid_buffer:
                self._schedule_cid_flush()

        if should_dispatch_now:
            self._dispatch_cid_buffer()


class MockModem(BaseModem):
    """
    Simulated modem for testing without physical telephone lines or USB modem hardware.
    Allows injecting simulated rings, caller ID packets, and testing hangup triggers.
    """

    def __init__(self):
        super().__init__()
        self.status = "SIMULATED"
        self.port_name = "VIRTUAL_SIMULATOR"
        self._running = False
        self._sim_thread: Optional[threading.Thread] = None

    def start(self):
        self._running = True
        self.status = "SIMULATED"
        logger.info("MockModem started in Simulation Mode.")
        if self.on_status_change:
            self.on_status_change("SIMULATED", "Running in virtual simulation mode")

    def stop(self):
        self._running = False
        self.status = "DISCONNECTED"

    def hangup(self, delay_sec: float = 0.8) -> bool:
        logger.info(f"[SIMULATOR] Off-hook ATH1 -> Delay {delay_sec}s -> On-hook ATH0 (Call Blocked)")
        self.is_off_hook = True
        if self.on_raw_log:
            self.on_raw_log(">>> ATH1 (Simulator: Off-Hook)")
        time.sleep(delay_sec)
        self.is_off_hook = False
        if self.on_raw_log:
            self.on_raw_log(">>> ATH0 (Simulator: Hung up)")
        self.active_call = None
        return True

    def send_at_command(self, cmd: str, timeout: float = 2.0) -> str:
        cmd_upper = cmd.strip().upper()
        if self.on_raw_log:
            self.on_raw_log(f">>> {cmd.strip()}")
        if "ATI" in cmd_upper or "AT+GMM" in cmd_upper:
            resp = "PiCallFirewall Virtual 56K Modem Simulator v1.0\nOK"
        elif "AT+VCID" in cmd_upper or "AT#CID" in cmd_upper:
            resp = "OK"
        elif "ATH1" in cmd_upper:
            self.is_off_hook = True
            resp = "OK"
        elif "ATH0" in cmd_upper:
            self.is_off_hook = False
            resp = "OK"
        else:
            resp = "OK"
        if self.on_raw_log:
            self.on_raw_log(f"<<< {resp}")
        return resp

    def simulate_incoming_call(self, number: str, name: str, ring_count: int = 1):
        """Spawns a thread to simulate a realistic incoming telephone ring and Caller ID packet."""
        def _sim():
            logger.info(f"[SIMULATOR] Incoming simulated call: {number} ('{name}')")
            self.active_call = {
                "start_time": time.time(),
                "rings": 1,
                "number": number,
                "name": name,
                "raw": ["RING", f"DATE = 1003", f"TIME = 0930", f"NMBR = {number}", f"NAME = {name}"]
            }

            # 1st Ring
            if self.on_raw_log:
                self.on_raw_log("<<< RING")
            if self.on_ring:
                self.on_ring(1)

            time.sleep(1.0)

            # Caller ID data delivered
            cid_str = f"RING\nDATE = 1003\nTIME = 0930\nNMBR = {number}\nNAME = {name}\n"
            if self.on_raw_log:
                for line in cid_str.strip().split("\n"):
                    self.on_raw_log(f"<<< {line}")

            if self.on_caller_id:
                self.on_caller_id(number, name, cid_str)

        threading.Thread(target=_sim, daemon=True).start()
