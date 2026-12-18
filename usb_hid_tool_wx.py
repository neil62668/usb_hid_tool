import ctypes
import ctypes.wintypes as wt
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Literal
import hid
import wx
import wx._adv
import wx._html
import wx._xml
import wx.richtext as rt


# ---------------------------------------------------------------------------
# 資源路徑解析函數 (支援原本執行與 PyInstaller 打包後的單一 EXE 環境)
# ---------------------------------------------------------------------------
def get_resource_path(relative_path):
    """取得資源檔案的絕對路徑，兼容開發環境與 PyInstaller 打包環境"""
    if hasattr(sys, "_MEIPASS"):
        base_path = Path(sys._MEIPASS)  # type: ignore[attr-defined]
    else:
        base_path = Path(__file__).resolve().parent
    return base_path / relative_path


def extract_version_from_appid(appid: str) -> str:
    """從 AppUserModelID 字串尾端擷取版號"""
    match = re.search(r"(\d+(?:\.\d+)+)$", appid.strip())
    return match.group(1) if match else ""


# ---------------------------------------------------------------------------
# Windows API 定義：讀取 HID Caps 取得 Input / Output / Feature 長度
# ---------------------------------------------------------------------------
class HIDP_CAPS(ctypes.Structure):
    _fields_ = [
        ("Usage", wt.USHORT),
        ("UsagePage", wt.USHORT),
        ("InputReportByteLength", wt.USHORT),
        ("OutputReportByteLength", wt.USHORT),
        ("FeatureReportByteLength", wt.USHORT),
        ("Reserved", wt.USHORT * 17),
        ("NumberLinkCollectionNodes", wt.USHORT),
        ("NumberInputButtonCaps", wt.USHORT),
        ("NumberInputValueCaps", wt.USHORT),
        ("NumberInputDataIndices", wt.USHORT),
        ("NumberOutputButtonCaps", wt.USHORT),
        ("NumberOutputValueCaps", wt.USHORT),
        ("NumberOutputDataIndices", wt.USHORT),
        ("NumberFeatureButtonCaps", wt.USHORT),
        ("NumberFeatureValueCaps", wt.USHORT),
        ("NumberFeatureDataIndices", wt.USHORT),
    ]


def get_hid_report_lengths(device_path):
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3

    handle = ctypes.windll.kernel32.CreateFileW(
        device_path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )

    if handle == -1 or handle == 0xFFFFFFFF:
        handle = ctypes.windll.kernel32.CreateFileW(
            device_path,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )

    if handle == -1 or handle == 0xFFFFFFFF:
        return 0, 0, 0

    preparsed_data = ctypes.c_void_p()
    caps = HIDP_CAPS()
    i_len, o_len, f_len = 0, 0, 0

    try:
        if ctypes.windll.hid.HidD_GetPreparsedData(handle, ctypes.byref(preparsed_data)):
            if ctypes.windll.hid.HidP_GetCaps(preparsed_data, ctypes.byref(caps)) == 0x00110000:
                i_len = caps.InputReportByteLength
                o_len = caps.OutputReportByteLength
                f_len = caps.FeatureReportByteLength
            ctypes.windll.hid.HidD_FreePreparsedData(preparsed_data)
    except Exception:
        pass
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)

    return i_len, o_len, f_len


def win32_get_input_report(device_path, request_bytes, expected_i_len):
    """
    透過 Win32 HidD_GetInputReport 主動發送 Control Pipe Request 索取 Input Report
    """
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_WRITE = 0x00000002
    OPEN_EXISTING = 3

    path_str = device_path.decode("utf-8", errors="ignore") if isinstance(device_path, bytes) else str(device_path)

    handle = ctypes.windll.kernel32.CreateFileW(
        path_str,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )

    if handle == -1 or handle == 0xFFFFFFFF:
        err_code = ctypes.windll.kernel32.GetLastError()
        return False, f"CreateFileW 開啟失敗 (Win32 Error Code: {err_code})"

    try:
        buf_len = max(len(request_bytes), expected_i_len)
        buffer = ctypes.create_string_buffer(buf_len)

        # 將 request 內容拷貝至 buffer 前段
        ctypes.memmove(buffer, request_bytes, len(request_bytes))

        # 呼叫 HidD_GetInputReport
        success = ctypes.windll.hid.HidD_GetInputReport(handle, buffer, buf_len)

        if success:
            res_bytes = bytes(buffer.raw[:expected_i_len])
            return True, res_bytes
        else:
            err_code = ctypes.windll.kernel32.GetLastError()
            return False, f"HidD_GetInputReport 失敗 (Win32 Error Code: {err_code})"

    except Exception as e:
        return False, f"Win32 API 調用例外: {str(e)}"
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


# ---------------------------------------------------------------------------
# Airoha 黏包串流解析器 (精準規則：僅允許 0x5B 與 0x5B 後接的第一個 0x5D)
# ---------------------------------------------------------------------------
def parse_airoha_stuck_packets(raw_bytes: bytes, extract_valid_response_only: bool = True) -> list[bytes]:
    """
    根據 Airoha USB Data Format 與 RCMD 規格切分封包

    規則：
    1. 0x5B 必為正牌 Response
    2. 只有「緊跟在 0x5B 後面」的第一個 0x5D 才視為合法 Payload
    3. 在 0x5B 前面、或是 0x5B+0x5D 之後出現的 0x5D 皆為 Notification

    :param extract_valid_response_only:
        True  -> 只切出正確回應 (0x5B 以及緊跟在後的單一 0x5D)，給 Get Report 使用
        False -> 只切出多餘通知 (0x5B 前面與第二個之後的 0x5D)，給 Clear 功能使用
    """
    sub_packets: list[bytes] = []
    if len(raw_bytes) < 3:
        return sub_packets

    # 解析 USB Header
    report_id = raw_bytes[0]
    usb_len = raw_bytes[1]
    target_dev = raw_bytes[2]  # 0x00 Local, 0x80 Remote

    # 資料有效範圍：從 Byte 3 開始，長度最大為 usb_len
    data_start = 3
    data_end = min(3 + usb_len, len(raw_bytes))

    cursor = data_start
    found_5b = False
    has_attached_5d = False

    while cursor < data_end - 3:
        if raw_bytes[cursor] == 0x05 and raw_bytes[cursor + 1] in (0x5B, 0x5C, 0x5D):
            rcmd_start = cursor
            type_byte = raw_bytes[cursor + 1]

            # 讀取 2-byte Length 欄位 (代表 RCMD ID + Payload 的長度，Little-Endian)
            if rcmd_start + 4 > data_end:
                break
            payload_and_id_len = int.from_bytes(raw_bytes[rcmd_start + 2 : rcmd_start + 4], byteorder="little")

            # 該 RCMD 區塊總大小 = Channel(1) + Type(1) + Length欄位(2) + ID與Payload長度
            rcmd_total_size = 4 + payload_and_id_len

            if rcmd_start + rcmd_total_size <= data_end:
                if type_byte == 0x5C:
                    # 0x5C 為事件/通知區塊，跳過不干擾後續 0x5B 定位
                    cursor = rcmd_start + rcmd_total_size
                    continue

                # 擷取完整的 RCMD 區塊
                rcmd_block = raw_bytes[rcmd_start : rcmd_start + rcmd_total_size]

                # 重新封裝成符合 Table 4-1 的標準 USB HID 封包格式以供突顯顯示
                # USB Byte 1 (Length) 填入該 RCMD 區塊大小
                full_sub_pkt = bytes([report_id, len(rcmd_block), target_dev]) + rcmd_block

                is_valid = False

                if type_byte == 0x5B:
                    found_5b = True
                    is_valid = True
                elif type_byte == 0x5D:
                    # 只有在已經看到 0x5B 且尚未接過 0x5D 時，這顆 0x5D 才算合法
                    if found_5b and not has_attached_5d:
                        is_valid = True
                        has_attached_5d = True
                    else:
                        is_valid = False

                # 依據調用目的過濾輸出
                if extract_valid_response_only and is_valid:
                    sub_packets.append(full_sub_pkt)
                elif not extract_valid_response_only and not is_valid:
                    sub_packets.append(full_sub_pkt)

                cursor = rcmd_start + rcmd_total_size
            else:
                # 若剩餘位元組不足以構成完整的 RCMD，代表被邊界截斷，停止解析
                break
        else:
            cursor += 1

    return sub_packets


def decode_payload_to_text(payload_bytes: bytes, placeholder: str = "·") -> str:
    """
    將資料欄位 Bytes 轉換為可讀文字：
    僅保留 ASCII 0x20 ~ 0x7E (32 ~ 126) 的可顯示字元；
    其餘數值以 placeholder (預設中點 '·') 標示。
    """
    chars: list[str] = []
    for b in payload_bytes:
        if 0x20 <= b <= 0x7E:
            chars.append(chr(b))
        else:
            chars.append(placeholder)
    return "".join(chars)


# ---------------------------------------------------------------------------
# 全時背景監測 Thread：採用 Callback + wx.CallAfter 實現跨執行緒解耦 (含 Debounce)
# ---------------------------------------------------------------------------
class USBGlobalMonitorThread(threading.Thread):
    def __init__(self, on_usb_changed_cb, on_target_disconnected_cb, debounce_time=0.3):
        super().__init__()
        self.daemon = True
        self.running = True
        self.target_path = None
        self.last_device_paths = set()

        self.on_usb_changed_cb = on_usb_changed_cb
        self.on_target_disconnected_cb = on_target_disconnected_cb

        # Debounce (防突發/防去抖動) 控制參數
        self.debounce_time = debounce_time
        self.pending_paths = None
        self.last_change_time = 0.0

    def set_target_path(self, path):
        self.target_path = path

    def clear_target_path(self):
        self.target_path = None

    def run(self):
        initial_devs = hid.enumerate()
        self.last_device_paths = {d.get("path") for d in initial_devs}

        while self.running:
            time.sleep(0.1)  # 縮短採樣週期以實現精確的 Debounce 計時
            if not self.running:
                break

            current_devs = hid.enumerate()
            current_paths = {d.get("path") for d in current_devs}
            now = time.time()

            # 偵測硬體變動並重置 Debounce 計時器
            if current_paths != self.last_device_paths:
                if self.pending_paths != current_paths:
                    self.pending_paths = current_paths
                    self.last_change_time = now

            # 只有在狀態持續穩定超過 debounce_time 後才正式觸發 Callback
            if self.pending_paths is not None:
                if (now - self.last_change_time) >= self.debounce_time:
                    self.last_device_paths = self.pending_paths
                    self.pending_paths = None
                    if self.on_usb_changed_cb:
                        wx.CallAfter(self.on_usb_changed_cb)  # type: ignore[reportCallIssue]

            # 若當前有連線中的目標裝置，專門檢查該裝置路徑是否因晶片重置失效或消失
            if self.target_path:
                path_still_exists = self.target_path in current_paths
                if not path_still_exists:
                    if self.on_target_disconnected_cb:
                        wx.CallAfter(self.on_target_disconnected_cb)  # type: ignore[reportCallIssue]
                    self.target_path = None  # 避免重複觸發

    def stop(self):
        self.running = False


# ---------------------------------------------------------------------------
# 背景中斷傳輸 (Interrupt IN) 監聽 Thread：持續抓取裝置回傳資料並回報主執行緒
# ---------------------------------------------------------------------------
class USBInterruptReadThread(threading.Thread):
    def __init__(self, dev: hid.device, read_len: int, on_data_received_cb, on_read_error_cb):
        super().__init__()
        self.daemon = True
        self._stop_event = threading.Event()
        self.dev = dev
        self.read_len = max(read_len, 64)
        self.on_data_received_cb = on_data_received_cb
        self.on_read_error_cb = on_read_error_cb

    def stop(self):
        self._stop_event.set()

    def is_stopped(self) -> bool:
        return self._stop_event.is_set()

    def run(self):
        while not self._stop_event.is_set():
            try:
                data = self.dev.read(self.read_len, timeout_ms=50)
                if self._stop_event.is_set():
                    break
                if data:
                    recv_bytes = bytes(data)
                    if self.on_data_received_cb:
                        wx.CallAfter(self.on_data_received_cb, recv_bytes)  # type: ignore[reportCallIssue]
                else:
                    time.sleep(0.01)
            except Exception as e:
                if not self._stop_event.is_set() and self.on_read_error_cb:
                    wx.CallAfter(self.on_read_error_cb, str(e))  # type: ignore[reportCallIssue]
                break


# ---------------------------------------------------------------------------
# GUI 主視窗
# ---------------------------------------------------------------------------
class USBHIDFrame(wx.Frame):
    ALLOWED_NAV_KEYS = {
        wx.WXK_BACK,
        wx.WXK_DELETE,
        wx.WXK_LEFT,
        wx.WXK_RIGHT,
        wx.WXK_UP,
        wx.WXK_DOWN,
        wx.WXK_HOME,
        wx.WXK_END,
    }

    BASE_WINDOW_SIZE = wx.Size(780, 660)

    def __init__(self, app_version: str = ""):
        base_title = "USB HID Tool"
        window_title = f"{base_title} {app_version}".strip() if app_version else base_title
        # 設定基礎視窗尺寸與最小尺寸，動態 command_type 列變動時再重算目標高度
        super().__init__(None, title=window_title, size=self.BASE_WINDOW_SIZE)
        self.SetMinSize(wx.Size(780, 620))

        self.dev: hid.device | None = None
        self.connected_path = None
        self.monitor_thread: USBGlobalMonitorThread | None = None
        self.interrupt_thread: USBInterruptReadThread | None = None
        self.device_info_list: list[dict] = []
        # 分組式 JSON 命令資料 {command_type: [{"command_name": ..., "command_hex": ...}, ...]}
        self.grouped_cmd_data: dict[str, list[dict[str, str]]] = {}
        # 動態生成的每列元件 [{"type": ..., "checkbox": ..., "combo": ..., "commands": ...}, ...]
        self.dynamic_cmd_rows: list[dict] = []
        # 記錄使用者最後挑選的單筆命令 (cmd_type, cmd_name, cmd_hex) 供 Run One 使用
        self.active_single_cmd: tuple[str, str, str] | None = None
        self.stop_requested = False  # 控制 Run All 中止標記
        self.is_batch_running = False  # 控制 Run One/Run All 執行期間的 UI 鎖定狀態
        self._ui_initialized = False  # 避免建構期間各區塊尚未齊全時提前觸發視窗重算

        # 動態 Report 長度紀錄 (由 HIDP_CAPS 決定)
        self.dev_caps_i_len = 0
        self.dev_caps_o_len = 0
        self.dev_caps_f_len = 0

        self.initUI()
        self.start_global_monitor()

    # ---------------------------------------------------------------------------
    # TextCtrl 輸入字元過濾器 (純數字 0-9 / 十六進位 HEX)
    # ---------------------------------------------------------------------------
    def bind_digits_only(self, ctrl: wx.TextCtrl):
        """限制 TextCtrl 僅能輸入十進位數字 0-9（同時過濾貼上的非數字字元）"""

        def on_char(event: wx.KeyEvent):
            key = event.GetKeyCode()
            if key in self.ALLOWED_NAV_KEYS or event.ControlDown() or event.AltDown():
                event.Skip()
                return
            if ord("0") <= key <= ord("9"):
                event.Skip()
                return
            # 擋掉 '-'、'.'、空白及所有非 0-9 字元

        def on_text(event: wx.CommandEvent):
            val = ctrl.GetValue()
            cleaned = re.sub(r"[^0-9]", "", val)
            if cleaned != val:
                pos = ctrl.GetInsertionPoint()
                ctrl.ChangeValue(cleaned)
                ctrl.SetInsertionPoint(min(pos, len(cleaned)))
            event.Skip()

        ctrl.Bind(wx.EVT_CHAR, on_char)
        ctrl.Bind(wx.EVT_TEXT, on_text)

    def bind_hex_only(self, ctrl: wx.TextCtrl, allow_space: bool = False):
        """限制 TextCtrl 僅能輸入十六進位字元 0-9, A-F, a-f（可選擇是否允許空白/換行分隔）"""
        pattern = r"[^0-9A-Fa-f\s]" if allow_space else r"[^0-9A-Fa-f]"

        def on_char(event: wx.KeyEvent):
            key = event.GetKeyCode()
            if key in self.ALLOWED_NAV_KEYS or event.ControlDown() or event.AltDown():
                event.Skip()
                return
            if allow_space and key in (wx.WXK_SPACE, wx.WXK_RETURN, wx.WXK_NUMPAD_ENTER):
                event.Skip()
                return
            if (ord("0") <= key <= ord("9")) or (ord("A") <= key <= ord("F")) or (ord("a") <= key <= ord("f")):
                event.Skip()
                return
            # 擋掉所有非十六進位字元

        def on_text(event: wx.CommandEvent):
            val = ctrl.GetValue()
            cleaned = re.sub(pattern, "", val)
            if cleaned != val:
                pos = ctrl.GetInsertionPoint()
                ctrl.ChangeValue(cleaned)
                ctrl.SetInsertionPoint(min(pos, len(cleaned)))
            event.Skip()

        ctrl.Bind(wx.EVT_CHAR, on_char)
        ctrl.Bind(wx.EVT_TEXT, on_text)

    def initUI(self):
        """建立主視窗面板與四個 wx.StaticBoxSizer 區塊化佈局"""
        self.main_panel = wx.Panel(self)
        main_sizer = wx.BoxSizer(wx.VERTICAL)

        # 1. 裝置偵測與連接控制
        main_sizer.Add(self._build_device_section(self.main_panel), 0, wx.EXPAND | wx.ALL, 3)
        # 2. 命令清單載入與裝置通訊
        main_sizer.Add(self._build_cmd_section(self.main_panel), 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 3)
        # 3. 封包突顯與轉換
        main_sizer.Add(self._build_highlight_section(self.main_panel), 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 3)
        # 4. 日誌輸出與保存
        main_sizer.Add(self._build_log_section(self.main_panel), 1, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 3)

        self.main_panel.SetSizer(main_sizer)

        # 所有區塊建構完成後再啟用動態自適應並執行完整排版
        self._ui_initialized = True
        self._render_empty_dynamic_placeholder()

        # 視窗關閉事件綁定
        self.Bind(wx.EVT_CLOSE, self.on_close)

        # 初始化連線狀態控制 (停用未連線的組件)
        self.update_ui_state()

        # 啟動時自動掃描一次裝置
        self.refresh_devices()

        # 確保主面板與視窗完整套用尺寸
        self.main_panel.Layout()
        self.Layout()

    # ---------------------------------------------------------------------------
    # UI 區塊建構子與事件綁定 (wx.StaticBoxSizer)
    # ---------------------------------------------------------------------------
    def _build_device_section(self, parent):
        """1. 裝置偵測與連接控制"""
        box = wx.StaticBox(parent, label="<1> 裝置偵測與連接控制")
        box_sizer = wx.StaticBoxSizer(box, wx.VERTICAL)

        top_sizer = wx.BoxSizer(wx.HORIZONTAL)
        self.refresh_btn = wx.Button(box, label="Refresh")
        self.refresh_btn.Bind(wx.EVT_BUTTON, self.on_btn_refresh)

        self.device_combo = wx.ComboBox(box, style=wx.CB_READONLY)

        self.connect_btn = wx.Button(box, label="Connect")
        self.connect_btn.Bind(wx.EVT_BUTTON, self.on_btn_connect)

        top_sizer.Add(self.refresh_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        top_sizer.Add(self.device_combo, 1, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        top_sizer.Add(self.connect_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        box_sizer.Add(top_sizer, 0, wx.EXPAND)
        return box_sizer

    def _build_cmd_section(self, parent):
        """2. 命令清單載入與裝置通訊"""
        box = wx.StaticBox(parent, label="<2> 命令清單載入與裝置通訊")
        v_sizer = wx.StaticBoxSizer(box, wx.VERTICAL)

        # 第一列：命令清單檔案載入按鈕與目前載入檔案狀態顯示
        top_sizer = wx.BoxSizer(wx.HORIZONTAL)
        self.load_cmd_btn = wx.Button(box, label="Load CMD List")
        self.load_cmd_btn.Bind(wx.EVT_BUTTON, self.on_btn_load_cmd)

        self.cmd_file_label = wx.StaticText(box, label="-- 請先載入命令清單 (JSON) --")
        self.select_all_cmd_btn = wx.Button(box, label="全部勾選")
        self.select_all_cmd_btn.Bind(wx.EVT_BUTTON, self.on_btn_select_all_cmd)
        self.deselect_all_cmd_btn = wx.Button(box, label="取消全選")
        self.deselect_all_cmd_btn.Bind(wx.EVT_BUTTON, self.on_btn_deselect_all_cmd)

        top_sizer.Add(self.load_cmd_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        top_sizer.Add(self.cmd_file_label, 1, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        top_sizer.Add(self.select_all_cmd_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        top_sizer.Add(
            self.deselect_all_cmd_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )

        # 動態區：未載入清單時維持空高度（0 列），載入後依有效 command_type 數量自動產生每排 (wx.CheckBox + wx.ComboBox)
        self.dynamic_cmd_panel = wx.Panel(box)
        self.dynamic_cmd_sizer = wx.BoxSizer(wx.VERTICAL)
        self.dynamic_cmd_panel.SetSizer(self.dynamic_cmd_sizer)

        # 批次執行項目勾選框 (CheckBoxes) 與間隔時間
        r2_sizer = wx.BoxSizer(wx.HORIZONTAL)
        lbl_batch = wx.StaticText(box, label="批次執行項目：")

        self.chk_set_feature = wx.CheckBox(box, label="Set Feature")
        self.chk_get_feature = wx.CheckBox(box, label="Get Feature")
        self.chk_set_report = wx.CheckBox(box, label="Set Report")
        self.chk_get_report = wx.CheckBox(box, label="Get Report")

        action_delay_label = wx.StaticText(box, label="項目間隔時間 (ms)：")
        self.action_delay_input = wx.TextCtrl(box, value="100", size=wx.Size(50, 20))
        self.action_delay_input.SetMaxLength(5)
        self.bind_digits_only(self.action_delay_input)

        for w in [
            lbl_batch,
            self.chk_set_feature,
            self.chk_get_feature,
            self.chk_set_report,
            self.chk_get_report,
            action_delay_label,
            self.action_delay_input,
        ]:
            r2_sizer.Add(w, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        # Run One / Run All / Stop 按鈕列
        run_btn_sizer = wx.BoxSizer(wx.HORIZONTAL)

        self.run_one_btn = wx.Button(box, label="Run One", size=wx.Size(75, -1))
        self.run_one_btn.Bind(wx.EVT_BUTTON, self.on_btn_run_one)
        self.run_one_btn.Enable(False)

        self.run_all_btn = wx.Button(box, label="Run All", size=wx.Size(75, -1))
        self.run_all_btn.Bind(wx.EVT_BUTTON, self.on_btn_run_all)
        self.run_all_btn.Enable(False)

        self.stop_run_btn = wx.Button(box, label="Stop", size=wx.Size(75, -1))
        self.stop_run_btn.Bind(wx.EVT_BUTTON, self.on_btn_stop_run)
        self.stop_run_btn.Enable(False)

        run_btn_sizer.Add(self.run_one_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        run_btn_sizer.Add(self.run_all_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        run_btn_sizer.Add(self.stop_run_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        # HEX 資料輸入與 Report ID 自動轉置 / Airoha 清除設定
        self.input_label = wx.StaticText(box, label="HEX 資料輸入 (未滿長度自動補 0x00，超過則阻擋)")

        self.hex_input = wx.TextCtrl(box, style=wx.TE_MULTILINE | wx.TE_BESTWRAP, size=wx.Size(-1, 36))
        self.hex_input.SetHint("例如: 00 01 02 03 或 06 06 00 05 5A 02 00 23 2F")
        self.bind_hex_only(self.hex_input, allow_space=True)

        convert_sizer = wx.BoxSizer(wx.HORIZONTAL)
        self.chk_auto_convert = wx.CheckBox(box, label="啟用 Get Report 自動轉換 Report ID:")
        self.chk_auto_convert.SetValue(False)
        self.chk_auto_convert.Bind(wx.EVT_CHECKBOX, self.on_convert_toggled)

        convert_label = wx.StaticText(box, label="0x")
        self.get_report_id_input = wx.TextCtrl(box, value="07", size=wx.Size(25, 20))
        self.get_report_id_input.SetMaxLength(2)
        self.bind_hex_only(self.get_report_id_input, allow_space=False)

        self.chk_clear_airoha = wx.CheckBox(box, label="清除 Airoha 系統類通知封包 (Airoha IC 建議勾選)")
        self.chk_clear_airoha.SetValue(False)

        convert_sizer.Add(
            self.chk_auto_convert, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )
        convert_sizer.Add(convert_label, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        convert_sizer.Add(
            self.get_report_id_input, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )
        convert_sizer.AddSpacer(8)
        convert_sizer.Add(
            self.chk_clear_airoha, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )

        # Set/Get Feature 及 Set/Get Report 獨立操作按鈕區塊
        action_sizer = wx.BoxSizer(wx.HORIZONTAL)

        self.set_feature_btn = wx.Button(box, label="Set Feature")
        self.set_feature_btn.Bind(wx.EVT_BUTTON, self.on_btn_set_feature)

        self.get_feature_btn = wx.Button(box, label="Get Feature")
        self.get_feature_btn.Bind(wx.EVT_BUTTON, self.on_btn_get_feature)

        self.set_report_btn = wx.Button(box, label="Set Report")
        self.set_report_btn.Bind(wx.EVT_BUTTON, self.on_btn_set_report)

        self.get_report_btn = wx.Button(box, label="Get Report")
        self.get_report_btn.Bind(wx.EVT_BUTTON, self.on_btn_get_report)

        btn_list = [self.set_feature_btn, self.get_feature_btn, self.set_report_btn, self.get_report_btn]
        for idx, btn in enumerate(btn_list):
            flag = wx.TOP | wx.BOTTOM | (wx.RIGHT if idx < len(btn_list) - 1 else 0)
            action_sizer.Add(btn, 1, flag | wx.LEFT, 2 if idx == 0 else 0)

        # 中斷傳輸獨立功能說明與監聽按鈕
        interrupt_sizer = wx.BoxSizer(wx.HORIZONTAL)
        self.interrupt_hint = wx.StaticText(
            box,
            label="提醒：若 USB HID 裝置不支援控制 (Control) 傳輸，請改用中斷 (Interrupt) 傳輸來抓取資料",
        )
        self.interrupt_btn = wx.Button(box, label="開始監聽 USB HID 中斷傳輸")
        self.interrupt_btn.Bind(wx.EVT_BUTTON, self.on_btn_toggle_interrupt)
        self.interrupt_btn.Enable(False)

        interrupt_sizer.Add(
            self.interrupt_hint, 1, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )
        interrupt_sizer.Add(
            self.interrupt_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )

        v_sizer.Add(top_sizer, 0, wx.EXPAND)
        v_sizer.Add(self.dynamic_cmd_panel, 0, wx.EXPAND)
        v_sizer.Add(r2_sizer, 0, wx.EXPAND)
        v_sizer.Add(run_btn_sizer, 0, wx.EXPAND)
        v_sizer.Add(self.input_label, 0, wx.LEFT | wx.RIGHT | wx.TOP, 3)
        v_sizer.Add(self.hex_input, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM, 2)
        v_sizer.Add(convert_sizer, 0, wx.EXPAND)
        v_sizer.Add(action_sizer, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM, 2)
        v_sizer.Add(interrupt_sizer, 0, wx.EXPAND)
        return v_sizer

    def _build_highlight_section(self, parent):
        """3. 封包突顯與轉換"""
        box = wx.StaticBox(parent, label="<3> 封包突顯與轉換")
        sizer = wx.StaticBoxSizer(box, wx.VERTICAL)

        # 第一排：三個 CheckBox 開關
        r1_sizer = wx.BoxSizer(wx.HORIZONTAL)

        self.chk_enable_highlight = wx.CheckBox(box, label="啟用封包突顯")
        self.chk_enable_highlight.SetValue(True)  # 預設開啟
        self.chk_enable_highlight.Bind(wx.EVT_CHECKBOX, self.on_highlight_toggled)

        self.chk_big_endian = wx.CheckBox(box, label="長度欄位大小數值為 Big-Endian 排列")
        self.chk_big_endian.SetValue(False)  # 預設 Little-Endian

        self.chk_decode_ascii = wx.CheckBox(box, label="轉換資料欄位為 ASCII 文字(非可列印字元以 · 替代)")
        self.chk_decode_ascii.SetValue(False)  # 預設關閉

        r1_sizer.Add(
            self.chk_enable_highlight, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )
        r1_sizer.AddSpacer(8)
        r1_sizer.Add(self.chk_big_endian, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r1_sizer.AddSpacer(8)
        r1_sizer.Add(self.chk_decode_ascii, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        # 第二排：偏移量與長度的參數輸入框
        r2_sizer = wx.BoxSizer(wx.HORIZONTAL)

        lbl_len_offset = wx.StaticText(box, label="長度欄位偏移 (Offset)：")
        self.txt_len_offset = wx.TextCtrl(box, value="1", size=wx.Size(25, 20))
        self.txt_len_offset.SetMaxLength(2)
        self.bind_digits_only(self.txt_len_offset)

        lbl_len_length = wx.StaticText(box, label="長度欄位大小 (Bytes)：")
        self.txt_len_length = wx.TextCtrl(box, value="1", size=wx.Size(25, 20))
        self.txt_len_length.SetMaxLength(2)
        self.bind_digits_only(self.txt_len_length)

        lbl_payload_offset = wx.StaticText(box, label="資料欄位偏移 (Offset)：")
        self.txt_payload_offset = wx.TextCtrl(box, value="3", size=wx.Size(25, 20))
        self.txt_payload_offset.SetMaxLength(2)
        self.bind_digits_only(self.txt_payload_offset)

        r2_sizer.Add(lbl_len_offset, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r2_sizer.Add(self.txt_len_offset, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r2_sizer.AddSpacer(8)

        r2_sizer.Add(lbl_len_length, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r2_sizer.Add(self.txt_len_length, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r2_sizer.AddSpacer(8)

        r2_sizer.Add(lbl_payload_offset, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r2_sizer.Add(self.txt_payload_offset, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        # 第三排：封包突顯設定快速鍵按鈕
        r3_sizer = wx.BoxSizer(wx.HORIZONTAL)

        lbl_highlight_shortcut = wx.StaticText(box, label="突顯設定快速鍵：")
        r3_sizer.Add(lbl_highlight_shortcut, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        self.apply_airoha_usb_btn = wx.Button(box, label="Airoha USB")
        self.apply_airoha_usb_btn.Bind(wx.EVT_BUTTON, self.on_btn_apply_airoha_usb)

        self.apply_airoha_race_btn = wx.Button(box, label="Airoha RACE")
        self.apply_airoha_race_btn.Bind(wx.EVT_BUTTON, self.on_btn_apply_airoha_race)

        self.apply_valkyrie_t3_btn = wx.Button(box, label="Valkyrie T3")
        self.apply_valkyrie_t3_btn.Bind(wx.EVT_BUTTON, self.on_btn_apply_valkyrie_t3)

        r3_sizer.Add(
            self.apply_airoha_usb_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )
        r3_sizer.Add(
            self.apply_airoha_race_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )
        r3_sizer.Add(
            self.apply_valkyrie_t3_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2
        )

        sizer.Add(r1_sizer, 0, wx.EXPAND)
        sizer.Add(r2_sizer, 0, wx.EXPAND)
        sizer.Add(r3_sizer, 0, wx.EXPAND)
        return sizer

    def _build_log_section(self, parent):
        """4. 日誌輸出與保存"""
        box = wx.StaticBox(parent, label="<4> 日誌輸出與保存")
        sizer = wx.StaticBoxSizer(box, wx.VERTICAL)

        # 標題列與 Clear / Save 按鈕
        r4_sizer = wx.BoxSizer(wx.HORIZONTAL)

        lbl_log = wx.StaticText(box, label="輸出日誌：")
        r4_sizer.Add(lbl_log, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r4_sizer.AddStretchSpacer(1)

        self.clear_log_btn = wx.Button(box, label="Clear Log")
        self.clear_log_btn.Bind(wx.EVT_BUTTON, self.on_btn_clear_log)

        self.save_log_btn = wx.Button(box, label="Save Log")
        self.save_log_btn.Bind(wx.EVT_BUTTON, self.on_btn_save_log)

        r4_sizer.Add(self.clear_log_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)
        r4_sizer.Add(self.save_log_btn, 0, wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 2)

        sizer.Add(r4_sizer, 0, wx.EXPAND)

        # Log 文字顯示區域 (RichTextCtrl)，預留頂部邊距避免首行被裁切
        self.log_text = rt.RichTextCtrl(
            box,
            style=wx.TE_MULTILINE | wx.TE_READONLY | wx.HSCROLL,
            size=wx.Size(-1, 140),
        )
        self.log_text.SetMinSize(wx.Size(-1, 120))

        # 直接對 RichTextCtrl 設定 Margins
        self.log_text.SetMargins(4, 0)

        font = wx.Font(10, wx.FONTFAMILY_TELETYPE, wx.FONTSTYLE_NORMAL, wx.FONTWEIGHT_NORMAL)
        font.SetFaceName("Consolas")  # 設定字型為等寬字型
        self.log_text.SetFont(font)

        sizer.Add(self.log_text, 1, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.TOP | wx.BOTTOM, 2)
        return sizer

    def _auto_fit_window(self, prev_panel_height: int = 0):
        """依目前動態 command_type 面板高度重算視窗高度，避免多次載入造成高度累加"""
        if not getattr(self, "_ui_initialized", False):
            return

        # 1. 先讓動態面板與內部 Sizer 完成排版計算
        self.dynamic_cmd_sizer.Layout()
        self.dynamic_cmd_panel.Layout()

        # 2. 未載入動態列時，動態面板高度為 0，視窗回到基礎高度
        if not self.dynamic_cmd_rows:
            self.dynamic_cmd_panel.SetMinSize(wx.Size(-1, 0))
            self.dynamic_cmd_panel.SetSize(wx.Size(-1, 0))
            target_w = max(self.GetSize().GetWidth(), self.BASE_WINDOW_SIZE.GetWidth())
            target_h = self.BASE_WINDOW_SIZE.GetHeight()
        else:
            # 3. 依目前動態面板實際所需高度重算目標視窗高度
            new_panel_height = max(0, self.dynamic_cmd_sizer.GetMinSize().GetHeight())
            self.dynamic_cmd_panel.SetMinSize(wx.Size(-1, new_panel_height))
            self.dynamic_cmd_panel.SetSize(wx.Size(-1, new_panel_height))

            target_w = max(self.GetSize().GetWidth(), self.BASE_WINDOW_SIZE.GetWidth())
            target_h = max(self.BASE_WINDOW_SIZE.GetHeight(), self.BASE_WINDOW_SIZE.GetHeight() + new_panel_height)

        # 4. 檢查目標視窗高度是否超過目前螢幕工作區高度
        display_idx = wx.Display.GetFromWindow(self)
        if display_idx == wx.NOT_FOUND:
            display_idx = 0
        screen_h = wx.Display(display_idx).GetClientArea().GetHeight()
        if target_h > screen_h:
            wx.MessageBox(
                f"命令清單所設定之命令分類過多，程式視窗高度 ({target_h} px) 已超過螢幕高度 ({screen_h} px)，"
                "請重新調整命令分類的數量。",
                "程式視窗高度超過螢幕上限",
                wx.OK | wx.ICON_WARNING,
                self,
            )

        # 5. 套用目標尺寸並強制刷新版面
        self.Freeze()
        try:
            self.SetSize(wx.Size(target_w, target_h))
            if hasattr(self, "main_panel") and self.main_panel:
                self.main_panel.Layout()
                self.main_panel.Refresh()
            self.Layout()
        finally:
            self.Thaw()

    def _render_empty_dynamic_placeholder(self):
        """尚未載入分組 JSON 時將動態 command_type 區設為空（0 列）並保留排版位置"""
        self.dynamic_cmd_rows.clear()
        self.dynamic_cmd_panel.DestroyChildren()
        self.dynamic_cmd_sizer.Clear()
        self._auto_fit_window(prev_panel_height=0)

    def _reset_all_dynamic_combos_to_placeholder(self):
        """將所有分類 ComboBox 重置回 index 0（尚未選取提示項）並清除目前單筆選取狀態"""
        for row in self.dynamic_cmd_rows:
            combo: wx.ComboBox = row["combo"]
            if combo.GetCount() > 0:
                combo.SetSelection(0)
        self.active_single_cmd = None

    @staticmethod
    def _format_dynamic_checkbox_label(cmd_type: str, cmd_count: int, checked: bool) -> str:
        """依分類命令筆數與勾選狀態產生 CheckBox 標籤文字"""
        if checked:
            return f"{cmd_type} (列入 Run All: {cmd_count} 筆)"
        return f"{cmd_type} (不列入 Run All)"

    def _sync_dynamic_checkbox_label(self, row_info: dict):
        """同步更新單一 command_type CheckBox 的說明文字"""
        chk: wx.CheckBox = row_info["checkbox"]
        cmd_type: str = row_info["type"]
        cmd_count = len(row_info["commands"])
        chk.SetLabel(self._format_dynamic_checkbox_label(cmd_type, cmd_count, chk.IsChecked()))

    def _rebuild_dynamic_cmd_rows(self, grouped_data: dict[str, list[dict[str, str]]]):
        """依 JSON 的 command_type 鍵值動態建立 CheckBox + ComboBox 每一列（index 0 為提示文字）"""
        prev_panel_height = max(0, self.dynamic_cmd_panel.GetSize().GetHeight())
        self.dynamic_cmd_rows.clear()
        self.dynamic_cmd_panel.DestroyChildren()
        self.dynamic_cmd_sizer.Clear()

        # 先建立各列元件並計算所有分類 CheckBox 標籤的最大像素寬度（含勾選框方塊與間距）
        row_entries: list[tuple[str, list[dict[str, str]], wx.CheckBox, wx.ComboBox]] = []
        max_chk_width = 0
        chk_box_padding = 28

        for cmd_type, cmd_items in grouped_data.items():
            if not cmd_items:
                continue

            chk_label = self._format_dynamic_checkbox_label(cmd_type, len(cmd_items), True)
            chk = wx.CheckBox(self.dynamic_cmd_panel, label=chk_label)
            chk.SetValue(True)

            measured_w = chk.GetTextExtent(chk_label).width + chk_box_padding
            if measured_w > max_chk_width:
                max_chk_width = measured_w

            combo = wx.ComboBox(self.dynamic_cmd_panel, style=wx.CB_READONLY)
            combo.Append(f"尚未選取 {cmd_type} 任一命令")
            for idx, item in enumerate(cmd_items, 1):
                combo.Append(f"#{idx} {item['command_name']}")
            combo.SetSelection(0)

            row_entries.append((cmd_type, cmd_items, chk, combo))

        # 套用最長 command_type 推算出的統一 CheckBox 寬度，並讓 ComboBox 填滿右側剩餘寬度
        for cmd_type, cmd_items, chk, combo in row_entries:
            if max_chk_width > 0:
                chk.SetMinSize(wx.Size(max_chk_width, -1))

            row_sizer = wx.BoxSizer(wx.HORIZONTAL)

            row_info = {
                "type": cmd_type,
                "checkbox": chk,
                "combo": combo,
                "commands": cmd_items,
            }
            self.dynamic_cmd_rows.append(row_info)

            def _on_chk(evt: wx.CommandEvent, info: dict = row_info):
                self._on_dynamic_checkbox_toggled(evt, info)

            def _on_cmb(evt: wx.CommandEvent, info: dict = row_info):
                self._on_dynamic_combo_selected(evt, info)

            chk.Bind(wx.EVT_CHECKBOX, _on_chk)
            combo.Bind(wx.EVT_COMBOBOX, _on_cmb)

            row_sizer.Add(chk, 0, wx.TOP | wx.BOTTOM | wx.RIGHT | wx.ALIGN_CENTER_VERTICAL, 1)
            row_sizer.Add(combo, 1, wx.TOP | wx.BOTTOM | wx.ALIGN_CENTER_VERTICAL, 1)
            self.dynamic_cmd_sizer.Add(row_sizer, 0, wx.EXPAND | wx.TOP | wx.BOTTOM, 1)

        self._auto_fit_window(prev_panel_height=prev_panel_height)

        # 載入 JSON 尚未選取任何命令，不更動 active_single_cmd 與 hex_input
        self.active_single_cmd = None

    def _on_dynamic_checkbox_toggled(self, event: wx.CommandEvent, row_info: dict):
        """勾選 command_type CheckBox 時更新說明文字並同步 Run All 可用狀態"""
        self._sync_dynamic_checkbox_label(row_info)
        self.update_ui_state(preserve_batch_actions=True)
        event.Skip()

    def _on_dynamic_combo_selected(self, event: wx.CommandEvent, row_info: dict):
        """
        挑選某個 command_type 下的命令時：
        - 將其他分類的 ComboBox 自動重置回 index 0
        - 更新 active_single_cmd 與 hex_input
        """
        sel_idx = row_info["combo"].GetSelection()
        commands = row_info["commands"]

        # 若使用者選回 index 0（尚未選取提示項）
        if sel_idx <= 0 or not commands:
            self.active_single_cmd = None
            event.Skip()
            return

        cmd_idx = sel_idx - 1
        if 0 <= cmd_idx < len(commands):
            # 將其他分類的 ComboBox 重置回 index 0
            for other_row in self.dynamic_cmd_rows:
                if other_row is not row_info and other_row["combo"].GetCount() > 0:
                    other_row["combo"].SetSelection(0)

            cmd_item = commands[cmd_idx]
            cmd_name = cmd_item["command_name"]
            cmd_hex = cmd_item["command_hex"]
            self.active_single_cmd = (row_info["type"], cmd_name, cmd_hex)
            self.hex_input.SetValue(cmd_hex)
        event.Skip()

    # ---------------------------------------------------------------------------
    # 按鈕與控制項事件處理
    # ---------------------------------------------------------------------------
    def on_btn_refresh(self, event):
        self.refresh_devices()

    def on_btn_connect(self, event):
        self.toggle_connect()

    def on_btn_load_cmd(self, event):
        self.load_cmd_file()

    def on_btn_run_one(self, event):
        self.run_one()

    def on_btn_run_all(self, event):
        self.run_all()

    def on_btn_stop_run(self, event):
        self.stop_run_all()

    def on_btn_toggle_interrupt(self, event):
        if self.interrupt_thread is not None and self.interrupt_thread.is_alive():
            self.stop_interrupt_monitor(log_msg=True, reopen_dev=True)
        else:
            self.start_interrupt_monitor()

    def on_btn_set_feature(self, event):
        self.set_feature(clear_airoha=True)

    def on_btn_get_feature(self, event):
        self.get_feature(clear_airoha=False)

    def on_btn_set_report(self, event):
        self.set_report(clear_airoha=True)

    def on_btn_get_report(self, event):
        self.get_report(clear_airoha=False)

    def on_btn_apply_airoha_usb(self, event):
        self.txt_len_offset.SetValue("1")
        self.txt_len_length.SetValue("1")
        self.txt_payload_offset.SetValue("3")

    def on_btn_apply_airoha_race(self, event):
        self.txt_len_offset.SetValue("5")
        self.txt_len_length.SetValue("2")
        self.txt_payload_offset.SetValue("7")

    def on_btn_apply_valkyrie_t3(self, event):
        self.txt_len_offset.SetValue("6")
        self.txt_len_length.SetValue("1")
        self.txt_payload_offset.SetValue("9")

    def on_btn_clear_log(self, event):
        self.clear_log()

    def on_btn_save_log(self, event):
        self.save_log()

    def on_convert_toggled(self, event):
        """根據「自動Report ID轉換」勾選狀態連動決定輸入框是否可用"""
        self.get_report_id_input.Enable(self.chk_auto_convert.IsChecked() and not self.is_batch_running)

    def on_highlight_toggled(self, event):
        """封包資料結構參數 (偏移/大小/Big-Endian) 維持獨立可調，不與突顯開關強制連動"""
        event.Skip()

    # ---------------------------------------------------------------------------
    # 背景中斷傳輸 (Interrupt IN) 監聽控制
    # ---------------------------------------------------------------------------
    def _reopen_hid_device_handle(self) -> bool:
        """關閉現有 hid.device handle 並於同一個 connected_path 重新開啟"""
        if not self.connected_path:
            return False

        try:
            if self.dev is not None:
                try:
                    self.dev.close()
                except Exception:
                    pass
                self.dev = None

            new_dev = hid.device()
            new_dev.open_path(self.connected_path)
            new_dev.set_nonblocking(True)
            self.dev = new_dev

            if self.monitor_thread:
                self.monitor_thread.set_target_path(self.connected_path)
            return True
        except Exception as e:
            self.log(f"[警告] 重新開啟 HID 裝置連線失敗: {str(e)}")
            self.dev = None
            return False

    def start_interrupt_monitor(self):
        if self.connected_path is None:
            wx.MessageBox("請先連接 USB HID 裝置！", "警告", wx.OK | wx.ICON_WARNING, self)
            return

        if self.interrupt_thread is not None and self.interrupt_thread.is_alive():
            return

        # 若先前停止時已關閉 handle 或 handle 尚未建立，重新開啟乾淨的 hid.device handle
        if self.dev is None and not self._reopen_hid_device_handle():
            wx.MessageBox("無法重新開啟 USB HID 裝置進行中斷監聽！", "錯誤", wx.OK | wx.ICON_ERROR, self)
            return

        assert self.dev is not None
        read_len = self.dev_caps_i_len if self.dev_caps_i_len > 0 else 64
        self.interrupt_thread = USBInterruptReadThread(
            dev=self.dev,
            read_len=read_len,
            on_data_received_cb=self._on_interrupt_data_received,
            on_read_error_cb=self._on_interrupt_read_error,
        )
        self.interrupt_thread.start()
        self.interrupt_btn.SetLabel("停止監聽 USB HID 中斷傳輸")
        self.log(f"[Interrupt IN] 開始監聽 USB HID 中斷傳輸 (緩衝區長度: {read_len} Bytes)...")

    def stop_interrupt_monitor(self, log_msg: bool = False, reopen_dev: bool = False):
        thread = self.interrupt_thread
        self.interrupt_thread = None

        if thread is not None:
            thread.stop()
            if thread.is_alive() and threading.current_thread() is not thread:
                thread.join(timeout=0.5)

        # 停止背景 read 執行緒後關閉舊 handle，避免後續重啟時共用卡住/異常的 read 狀態
        if reopen_dev and self.connected_path is not None:
            self._reopen_hid_device_handle()
        elif not reopen_dev and self.dev is not None:
            try:
                self.dev.close()
            except Exception:
                pass
            self.dev = None

        if hasattr(self, "interrupt_btn") and self.interrupt_btn:
            self.interrupt_btn.SetLabel("開始監聽 USB HID 中斷傳輸")

        if log_msg:
            self.log("[Interrupt IN] 已停止監聽 USB HID 中斷傳輸。")

    def _on_interrupt_data_received(self, recv_bytes: bytes):
        if self.interrupt_thread is None or self.interrupt_thread.is_stopped():
            return
        title = f"[RX] Interrupt IN 接收資料 (長度: {len(recv_bytes)} Bytes):"
        self.log_payload(title, recv_bytes, len(recv_bytes), direction="<-")

    def _on_interrupt_read_error(self, err_msg: str):
        if self.interrupt_thread is None or self.interrupt_thread.is_stopped():
            return
        self.stop_interrupt_monitor(log_msg=False, reopen_dev=True)
        self.log(f"[錯誤] Interrupt IN 監聽發生例外: {err_msg}")

    # ---------------------------------------------------------------------------
    # 全時背景監測管理 (CallAfter 核心)
    # ---------------------------------------------------------------------------
    def start_global_monitor(self):
        self.monitor_thread = USBGlobalMonitorThread(
            on_usb_changed_cb=self.on_usb_changed, on_target_disconnected_cb=self.handle_unexpected_disconnect
        )
        self.monitor_thread.start()

    def on_usb_changed(self):
        if self.dev is None:
            self.log("[系統] 偵測到 USB 裝置變更，自動更新選單...")
            self.refresh_devices()

    def handle_unexpected_disconnect(self):
        if self.dev is None and self.connected_path is None:
            return

        self.stop_requested = True  # 若正在 Run All 亦一併中斷
        self.is_batch_running = False
        self.stop_interrupt_monitor(log_msg=False, reopen_dev=False)

        if self.monitor_thread:
            self.monitor_thread.clear_target_path()

        try:
            if self.dev:
                self.dev.close()
        except Exception:
            pass

        self.dev = None
        self.connected_path = None
        self.dev_caps_i_len = 0
        self.dev_caps_o_len = 0
        self.dev_caps_f_len = 0

        # 重置 UI 按鈕狀態
        self.connect_btn.SetLabel("Connect")
        self.device_combo.Enable(True)
        self.refresh_btn.Enable(True)

        self.input_label.SetLabel("HEX 資料輸入 (未滿長度自動補 0x00，超過則阻擋)")
        self.update_ui_state()

        self.log("[系統] 警告: 當前連線的 USB 裝置已被拔除或內部重置，已自動中斷連線！")
        wx.MessageBox(
            "偵測到 USB 裝置已被拔除或重置，系統已自動斷開連線！", "裝置狀態提示", wx.OK | wx.ICON_WARNING, self
        )

    # ---------------------------------------------------------------------------
    # 日誌寫入封裝 (核心底層與上層 API)
    # ---------------------------------------------------------------------------
    def _write_log_entry(self, write_func):
        """
        統一處理 RichTextCtrl 的日誌寫入流程：
        1. 強制將游標移至最末端 (防止滑鼠選取文字後寫入位置錯亂)
        2. 執行寫入邏輯
        3. 捲動至最新內容，並向上留出捲動緩衝避免頂部首行被半截裁切
        """
        self.log_text.SetInsertionPointEnd()
        write_func()
        last_pos = self.log_text.GetLastPosition()
        self.log_text.ShowPosition(last_pos)
        self.log_text.ScrollIntoView(last_pos, wx.WXK_END)
        if self.log_text.GetScrollPos(wx.VERTICAL) > 0:
            self.log_text.ScrollLines(-1)

    def log(self, message):
        """輸出標準日誌 (預設黑色)"""

        def _do_write():
            timestamp = datetime.now().strftime("[%H:%M:%S.%f]")[:-3] + "]"
            self.log_text.BeginTextColour(wx.BLACK)
            if "\n" in message:
                lines = message.split("\n")
                formatted_message = f"{timestamp} {lines[0]}"
                for line in lines[1:]:
                    formatted_message += f"\n{timestamp} {line}"
                self.log_text.WriteText(formatted_message + "\n")
            else:
                self.log_text.WriteText(f"{timestamp} {message}\n")
            self.log_text.EndTextColour()

        self._write_log_entry(_do_write)

    def log_payload(self, prefix_title, raw_bytes, total_caps_len, direction="->"):
        """
        將收發的 HEX 封包寫入 Log (支援突顯、單色模式與資料欄位轉文字)
        """

        def _do_write():
            timestamp = datetime.now().strftime("[%H:%M:%S.%f]")[:-3] + "]"

            # 確保第一行的格式與第二行的箭頭完全平行對齊
            self.log_text.BeginTextColour(wx.BLACK)
            self.log_text.WriteText(f"{timestamp} {prefix_title}\n")
            self.log_text.WriteText(f"{timestamp} [{direction}] ")

            try:
                len_offset = int(self.txt_len_offset.GetValue().strip())
                len_length = int(self.txt_len_length.GetValue().strip())
                payload_offset = int(self.txt_payload_offset.GetValue().strip())
                is_big_endian = self.chk_big_endian.IsChecked()
            except ValueError:
                len_offset, len_length, payload_offset, is_big_endian = 1, 1, 3, False

            # 解析長度欄位數值
            payload_len = 0
            if len_length > 0 and len(raw_bytes) >= (len_offset + len_length) and len_offset >= 0:
                len_bytes = raw_bytes[len_offset : len_offset + len_length]
                byte_order: Literal["big", "little"] = "big" if is_big_endian else "little"
                payload_len = int.from_bytes(len_bytes, byte_order)

            len_start_idx = len_offset
            len_end_idx = len_start_idx + len_length
            payload_start_idx = payload_offset
            payload_end_idx = payload_start_idx + payload_len

            # ------------------------------------------------------------------
            # 情境 A：未啟用突顯 -> 直接輸出單色 HEX 字串
            # ------------------------------------------------------------------
            if not self.chk_enable_highlight.IsChecked():
                hex_str = raw_bytes.hex(" ").upper()
                self.log_text.WriteText(hex_str + "\n")
            else:
                # --------------------------------------------------------------
                # 情境 B：啟用突顯 -> 進行 Length Field (紅) 與 Payload (藍) 解析輸出
                # --------------------------------------------------------------
                chunks: list[tuple[wx.Colour, str]] = []
                current_color: wx.Colour = wx.BLACK
                current_str = ""

                total_bytes = len(raw_bytes)
                for i, b in enumerate(raw_bytes):
                    # 如果是最後一個 Byte，就不加尾巴的空格，省下 1~2 個字元寬度！
                    hex_str = f"{b:02X}" if i == total_bytes - 1 else f"{b:02X} "

                    if len_start_idx <= i < len_end_idx:
                        color = wx.RED
                    elif payload_start_idx <= i < payload_end_idx:
                        color = wx.BLUE
                    else:
                        color = wx.BLACK

                    if color != current_color:
                        if current_str:
                            chunks.append((current_color, current_str))
                        current_color = color
                        current_str = hex_str
                    else:
                        current_str += hex_str

                if current_str:
                    chunks.append((current_color, current_str))

                # 批次寫入顏色區塊
                for color, text in chunks:
                    if color is not None:
                        self.log_text.BeginTextColour(color)
                        self.log_text.WriteText(text)
                        self.log_text.EndTextColour()

                self.log_text.WriteText("\n")

            # ------------------------------------------------------------------
            # 情境 C：若勾選「轉換資料欄位數值為文字」-> 輸出解析後文字
            # ------------------------------------------------------------------
            if self.chk_decode_ascii.IsChecked() and payload_len > 0 and payload_start_idx >= 0:
                payload_slice = raw_bytes[payload_start_idx : min(payload_end_idx, len(raw_bytes))]
                decoded_text = decode_payload_to_text(payload_slice)
                self.log_text.BeginTextColour(wx.BLUE)
                self.log_text.WriteText(f"{timestamp} [ASCII] {decoded_text}\n")
                self.log_text.EndTextColour()

            self.log_text.BeginTextColour(wx.BLACK)

        self._write_log_entry(_do_write)

    def clear_log(self):
        self.log_text.Clear()

    def save_log(self):
        log_content = self.log_text.GetValue()
        if not log_content.strip():
            wx.MessageBox("目前沒有任何 Log 紀錄可供儲存！", "提示", wx.OK | wx.ICON_INFORMATION, self)
            return

        vid_pid_prefix = "Disconnected"
        if self.dev and self.device_info_list:
            idx = self.device_combo.GetSelection()
            if 0 <= idx < len(self.device_info_list):
                dev_info = self.device_info_list[idx]
                vid = dev_info.get("vendor_id", 0)
                pid = dev_info.get("product_id", 0)
                vid_pid_prefix = f"{vid:04X}_{pid:04X}"

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_filename = f"{vid_pid_prefix}_log_{timestamp}.txt"

        with wx.FileDialog(
            self,
            "儲存 Log 紀錄",
            defaultFile=default_filename,
            wildcard="Text Files (*.txt)|*.txt|Log Files (*.log)|*.log|All Files (*)|*",
            style=wx.FD_SAVE | wx.FD_OVERWRITE_PROMPT,
        ) as file_dialog:
            if file_dialog.ShowModal() == wx.ID_CANCEL:
                return
            file_path = file_dialog.GetPath()

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(log_content)
            self.log(f"[系統] Log 已成功匯出至: {file_path}")
            wx.MessageBox("Log 紀錄已成功儲存！", "成功", wx.OK | wx.ICON_INFORMATION, self)
        except Exception as e:
            wx.MessageBox(f"儲存檔案失敗:\n{e}", "錯誤", wx.OK | wx.ICON_ERROR, self)

    def _refresh_run_all_btn_state(self):
        """僅依目前連線狀態、CAPS 長度與已勾選分類同步 Run All 按鈕可用狀態"""
        is_connected = self.dev is not None
        any_valid_caps = self.dev_caps_f_len > 0 or self.dev_caps_o_len > 0 or self.dev_caps_i_len > 0
        has_checked_group = self._has_any_checked_cmd_type()
        self.run_all_btn.Enable(is_connected and any_valid_caps and has_checked_group and not self.is_batch_running)

    def _has_any_checked_cmd_type(self) -> bool:
        """檢查是否有至少一個 command_type CheckBox 被勾選且含有有效命令"""
        return any(row["checkbox"].IsChecked() and len(row["commands"]) > 0 for row in self.dynamic_cmd_rows)

    def _set_all_dynamic_cmd_checked(self, checked: bool):
        """批次勾選或取消所有動態產生的命令分類 CheckBox"""
        for row in self.dynamic_cmd_rows:
            if len(row["commands"]) > 0:
                row["checkbox"].SetValue(checked)
                self._sync_dynamic_checkbox_label(row)
        self.update_ui_state(preserve_batch_actions=True)

    def on_btn_select_all_cmd(self, event):
        """全部勾選動態產生的命令分類"""
        self._set_all_dynamic_cmd_checked(True)

    def on_btn_deselect_all_cmd(self, event):
        """取消全選動態產生的命令分類"""
        self._set_all_dynamic_cmd_checked(False)

    def _set_dynamic_rows_enabled(self, enabled: bool):
        """同步啟用/停用所有動態產生的 CheckBox 與 ComboBox"""
        for row in self.dynamic_cmd_rows:
            has_cmds = len(row["commands"]) > 0
            row["checkbox"].Enable(enabled and has_cmds)
            row["combo"].Enable(enabled and has_cmds)

    def update_ui_state(self, preserve_batch_actions=False):
        """根據連線狀態、裝置 CAPS 長度與分組 CMD 列表，動態控制按鈕與 CheckBox 開關與勾選狀態"""
        is_connected = self.dev is not None
        has_checked_group = self._has_any_checked_cmd_type()

        self.load_cmd_btn.Enable(is_connected and not self.is_batch_running)
        has_dynamic_cmds = any(len(row["commands"]) > 0 for row in self.dynamic_cmd_rows)
        can_toggle_all_cmds = is_connected and not self.is_batch_running and has_dynamic_cmds
        self.select_all_cmd_btn.Enable(can_toggle_all_cmds)
        self.deselect_all_cmd_btn.Enable(can_toggle_all_cmds)
        self.action_delay_input.Enable(is_connected and not self.is_batch_running)
        self.interrupt_btn.Enable(is_connected and not self.is_batch_running)

        if not is_connected:
            if self.interrupt_thread is not None:
                self.stop_interrupt_monitor(log_msg=False, reopen_dev=False)
            self.interrupt_btn.SetLabel("開始監聽 USB HID 中斷傳輸")

            self._set_dynamic_rows_enabled(False)
            self.run_one_btn.Enable(False)
            self.run_all_btn.Enable(False)
            self.stop_run_btn.Enable(False)
            self.set_feature_btn.Enable(False)
            self.get_feature_btn.Enable(False)
            self.set_report_btn.Enable(False)
            self.get_report_btn.Enable(False)

            for chk in [self.chk_set_feature, self.chk_get_feature, self.chk_set_report, self.chk_get_report]:
                chk.SetValue(False)
                chk.Enable(False)

            # 未連線時 convert_layout 停用
            self.chk_auto_convert.Enable(False)
            self.get_report_id_input.Enable(False)
            self.chk_clear_airoha.Enable(False)
            return

        has_f = self.dev_caps_f_len > 0
        has_o = self.dev_caps_o_len > 0
        has_i = self.dev_caps_i_len > 0

        # Set / Get Feature (對應 F)
        self.set_feature_btn.Enable(has_f and not self.is_batch_running)
        self.get_feature_btn.Enable(has_f and not self.is_batch_running)
        self.chk_set_feature.Enable(has_f and not self.is_batch_running)
        self.chk_get_feature.Enable(has_f and not self.is_batch_running)

        # Set Report (對應 O)
        self.set_report_btn.Enable(has_o and not self.is_batch_running)
        self.chk_set_report.Enable(has_o and not self.is_batch_running)

        # Get Report (對應 I)
        self.get_report_btn.Enable(has_i and not self.is_batch_running)
        self.chk_get_report.Enable(has_i and not self.is_batch_running)

        # 只有在 preserve_batch_actions=False 時才重新設定勾選狀態
        if not preserve_batch_actions:
            self.chk_set_feature.SetValue(has_f)
            self.chk_get_feature.SetValue(has_f)
            self.chk_set_report.SetValue(has_o)
            self.chk_get_report.SetValue(has_i)

        can_convert = has_o and has_i
        if not preserve_batch_actions:
            self.chk_auto_convert.SetValue(can_convert)

        can_edit_convert = can_convert and not self.is_batch_running
        self.chk_auto_convert.Enable(can_edit_convert)
        self.get_report_id_input.Enable(can_edit_convert and self.chk_auto_convert.IsChecked())

        # 連線狀態下啟用 Airoha 清除 CheckBox
        self.chk_clear_airoha.Enable(not self.is_batch_running)

        any_valid_caps = has_f or has_o or has_i
        self._set_dynamic_rows_enabled(not self.is_batch_running)
        self.run_one_btn.Enable(any_valid_caps and not self.is_batch_running)
        self.run_all_btn.Enable(any_valid_caps and has_checked_group and not self.is_batch_running)
        self.stop_run_btn.Enable(self.is_batch_running and not self.stop_requested)

    @staticmethod
    def _validate_grouped_json(raw_obj: object) -> tuple[dict[str, list[dict[str, str]]], list[str]]:
        """
        驗證分組式 JSON 結構 {"command_type": [{"command_name": ..., "command_hex": ...}, ...]}
        無任何有效命令的 command_type 不納入回傳字典，不建立對應 UI 列。
        """
        errors: list[str] = []
        valid_groups: dict[str, list[dict[str, str]]] = {}

        if not isinstance(raw_obj, dict):
            errors.append('JSON 最外層必須為物件格式 { "command_type": [ ... ] }。')
            return valid_groups, errors

        if not raw_obj:
            errors.append("JSON 內容為空，未定義任何 command_type。")
            return valid_groups, errors

        for cmd_type, items in raw_obj.items():
            type_name = str(cmd_type).strip()
            if not type_name:
                errors.append("發現空白的 command_type 鍵值，已略過。")
                continue

            if not isinstance(items, list):
                errors.append(f"分類 '{type_name}' 的值必須為陣列 (list)，已略過。")
                continue

            valid_items: list[dict[str, str]] = []
            for idx, entry in enumerate(items, start=1):
                if not isinstance(entry, dict):
                    errors.append(f"分類 '{type_name}' 第 {idx} 筆必須為物件，已略過。")
                    continue

                cmd_name = str(entry.get("command_name", "")).strip()
                cmd_hex_raw = str(entry.get("command_hex", "")).strip()

                if not cmd_name:
                    errors.append(f"分類 '{type_name}' 第 {idx} 筆缺少或空白 command_name，已略過。")
                    continue

                if not all(0x20 <= ord(ch) <= 0x7E for ch in cmd_name):
                    invalid_name_chars = sorted({ch for ch in cmd_name if not (0x20 <= ord(ch) <= 0x7E)})
                    errors.append(
                        f"分類 '{type_name}' 第 {idx} 筆 ('{cmd_name}') command_name 包含非 ASCII 可列印字元: "
                        f"{invalid_name_chars}"
                    )
                    continue

                if not cmd_hex_raw:
                    errors.append(f"分類 '{type_name}' 第 {idx} 筆 ('{cmd_name}') command_hex 不可為空白，已略過。")
                    continue

                if not re.fullmatch(r"[0-9A-Fa-f\s]+", cmd_hex_raw):
                    invalid_cmd_chars = sorted({ch for ch in cmd_hex_raw if not re.fullmatch(r"[0-9A-Fa-f\s]", ch)})
                    errors.append(
                        f"分類 '{type_name}' 第 {idx} 筆 ('{cmd_name}') 包含非法字元: "
                        f"{', '.join(repr(c) for c in invalid_cmd_chars)}"
                    )
                    continue

                compact_hex = re.sub(r"\s+", "", cmd_hex_raw)
                if not compact_hex:
                    errors.append(f"分類 '{type_name}' 第 {idx} 筆 ('{cmd_name}') command_hex 不可全為空白，已略過。")
                    continue

                if len(compact_hex) % 2 != 0:
                    errors.append(
                        f"分類 '{type_name}' 第 {idx} 筆 ('{cmd_name}') HEX 字元數 ({len(compact_hex)}) 為奇數，已略過。"
                    )
                    continue

                formatted_hex = " ".join(compact_hex[i : i + 2].upper() for i in range(0, len(compact_hex), 2))
                valid_items.append({"command_name": cmd_name, "command_hex": formatted_hex})

            if valid_items:
                valid_groups[type_name] = valid_items
            else:
                errors.append(f"分類 '{type_name}' 不包含任何有效命令，已略過不建立 UI 元件。")

        return valid_groups, errors

    def load_cmd_file(self):
        """載入分組命令 JSON 並依有效 command_type 數量動態重建 CheckBox + ComboBox 列"""
        with wx.FileDialog(
            self,
            "開啟命令清單檔案",
            wildcard="JSON Files (*.json)|*.json|All Files (*)|*",
            style=wx.FD_OPEN | wx.FD_FILE_MUST_EXIST,
        ) as file_dialog:
            if file_dialog.ShowModal() == wx.ID_CANCEL:
                return
            file_path = file_dialog.GetPath()

        cmd_filename = Path(file_path).name

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                loaded_obj = json.load(f)

            valid_groups, errors = self._validate_grouped_json(loaded_obj)
            total_cmds = sum(len(v) for v in valid_groups.values())

            if valid_groups:
                self.grouped_cmd_data = valid_groups
                self._rebuild_dynamic_cmd_rows(valid_groups)
                self.cmd_file_label.SetLabel(
                    f"已載入：{cmd_filename}（共 {len(valid_groups)} 個有效分類、{total_cmds} 筆命令）"
                )
            else:
                self.grouped_cmd_data.clear()
                self._render_empty_dynamic_placeholder()
                self.active_single_cmd = None
                self.cmd_file_label.SetLabel(f"載入失敗：{cmd_filename}")

            self.log(
                f"[命令載入] 完成解析「{cmd_filename}」：有效分類 {len(valid_groups)} 組、"
                f"有效命令 {total_cmds} 筆，錯誤 {len(errors)} 項。"
            )
            for err in errors:
                self.log(f"[命令格式錯誤] {err}")

            self.update_ui_state(preserve_batch_actions=True)

            if errors:
                summary_lines = errors[:10]
                if len(errors) > 10:
                    summary_lines.append(f"... 其餘 {len(errors) - 10} 項錯誤詳情請見輸出日誌。")
                dialog_title = "命令載入完成 (含格式錯誤)" if valid_groups else "命令載入失敗"
                dialog_icon = wx.ICON_WARNING if valid_groups else wx.ICON_ERROR
                wx.MessageBox(
                    f"共發現 {len(errors)} 項格式問題（已載入 {len(valid_groups)} 個有效分類、{total_cmds} 筆命令）：\n\n"
                    + "\n".join(summary_lines),
                    dialog_title,
                    wx.OK | dialog_icon,
                    self,
                )
            elif total_cmds == 0:
                wx.MessageBox(
                    "JSON 中未包含任何有效的 command_name / command_hex 命令！",
                    "警告",
                    wx.OK | wx.ICON_WARNING,
                    self,
                )

        except Exception as e:
            self.grouped_cmd_data.clear()
            self._render_empty_dynamic_placeholder()
            self.active_single_cmd = None
            self.cmd_file_label.SetLabel(f"載入失敗：{cmd_filename}")
            self.update_ui_state(preserve_batch_actions=True)
            self.log(f"[錯誤] 載入命令清單檔案失敗: {str(e)}")
            wx.MessageBox(f"讀取或解析 JSON 失敗:\n{e}", "錯誤", wx.OK | wx.ICON_ERROR, self)

    def stop_run_all(self):
        if self.is_batch_running and not self.stop_requested:
            self.stop_requested = True
            self.stop_run_btn.Enable(False)
            self.log("[Run All] 收到使用者中斷請求，等待當前命令完成後將自動停止...")

    def _safe_delay(self, delay_sec):
        start_time = time.time()
        while (time.time() - start_time) < delay_sec:
            wx.Yield()
            time.sleep(0.005)

    def _get_selected_batch_actions(self):
        """
        根據使用者勾選的 CheckBox 取得要執行的動作清單：
        關鍵邏輯：Set 類動作傳入 clear_airoha=True (發送前先幫管道淨空)；
        Get 類動作傳入 clear_airoha=False (嚴禁在讀取回應前清理，避免吞掉回應！)。
        """
        actions = []
        if self.chk_set_feature.IsChecked() and self.chk_set_feature.IsEnabled():
            actions.append(("Set Feature", lambda: self.set_feature(clear_airoha=True)))
        if self.chk_get_feature.IsChecked() and self.chk_get_feature.IsEnabled():
            actions.append(("Get Feature", lambda: self.get_feature(clear_airoha=False)))
        if self.chk_set_report.IsChecked() and self.chk_set_report.IsEnabled():
            actions.append(("Set Report", lambda: self.set_report(clear_airoha=True)))
        if self.chk_get_report.IsChecked() and self.chk_get_report.IsEnabled():
            actions.append(("Get Report", lambda: self.get_report(clear_airoha=False)))
        return actions

    def _get_checked_groups_for_run_all(self) -> list[dict]:
        """取得所有已勾選 CheckBox 且含有有效命令的 command_type 列"""
        return [row for row in self.dynamic_cmd_rows if row["checkbox"].IsChecked() and len(row["commands"]) > 0]

    # ---------------------------------------------------------------------------
    # Airoha 背景清道夫 (只清理非屬合法的通知類 0x5D)
    # ---------------------------------------------------------------------------
    def _clear_airoha_extra_packets_if_needed(self):
        """
        若勾選「清除 Airoha 系統類通知封包」，發送 0x07 索取。
        利用 extract_valid_response_only=False 切出「不合法的 0x5D」並進行清理。
        如果包含合法回應，清完穿插的廢包後停止清理。
        """
        if not self.chk_clear_airoha.IsChecked() or not self.connected_path or self.dev_caps_i_len <= 0:
            return

        try:
            req = bytearray(self.dev_caps_i_len)
            req[0] = 0x07

            max_attempts = 100
            attempt = 0
            total_sub_cleared = 0

            while attempt < max_attempts and self.connected_path:
                attempt += 1
                success, res = win32_get_input_report(self.connected_path, bytes(req), self.dev_caps_i_len)

                if not success or not isinstance(res, bytes) or len(res) == 0:
                    break

                # 若整包扣除 Report ID 後全為 0，代表緩衝區已淨空
                if len(res) > 1 and all(b == 0 for b in res[1:]):
                    break

                # 提取無效的多餘通知封包 (0x5B 前面的 0x5D，以及 0x5B+0x5D 之後的多餘 0x5D)
                invalid_sub_packets = parse_airoha_stuck_packets(res, extract_valid_response_only=False)

                if not invalid_sub_packets:
                    # 如果已經沒有任何不合法的通知封包，停止清理
                    break

                for sub_pkt in invalid_sub_packets:
                    total_sub_cleared += 1
                    self.log_payload(
                        f"[Airoha Clear] 自動清除 Airoha 系統類通知封包 #{total_sub_cleared}:",
                        sub_pkt,
                        len(sub_pkt),
                        direction="<-",
                    )

                # 檢查當前包內是否含有 0x5B；若有，說明剩下的資料包含有效回應，清除無效 0x5D 後立刻退出！
                has_response = any(res[i] == 0x05 and res[i + 1] == 0x5B for i in range(len(res) - 1))
                if has_response:
                    break

                wx.Yield()
                time.sleep(0.01)

            if total_sub_cleared > 0:
                time.sleep(0.03)

        except Exception as e:
            self.log(f"[警告] 清除 Airoha 系統類通知封包過程發生例外: {str(e)}")

    def run_one(self):
        if not self.dev:
            return

        actions = self._get_selected_batch_actions()
        if not actions:
            wx.MessageBox(
                "請至少勾選一個要執行的項目 (Set/Get Feature/Report)！", "未選擇項目", wx.OK | wx.ICON_WARNING, self
            )
            return

        try:
            delay_ms = int(self.action_delay_input.GetValue().strip())
            if delay_ms < 0:
                raise ValueError
            delay_sec = delay_ms / 1000.0
        except ValueError:
            wx.MessageBox("請輸入有效的延遲時間 (0 或正整數毫秒)！", "輸入錯誤", wx.OK | wx.ICON_WARNING, self)
            return

        # 鎖定 UI 按鈕
        self.is_batch_running = True
        self.stop_requested = False
        self.update_ui_state(preserve_batch_actions=True)

        try:
            self.log("==========================================")
            self._clear_airoha_extra_packets_if_needed()

            target_desc = (
                f"[{self.active_single_cmd[0]}] {self.active_single_cmd[1]}"
                if self.active_single_cmd
                else "自訂 HEX 輸入"
            )
            self.log(f"[Run One] 開始執行單組命令: {target_desc} (delay={delay_ms}ms)")
            self.log("==========================================")

            for i, (act_name, act_func) in enumerate(actions):
                act_func()
                wx.Yield()

                # 動作之間與動作完成後皆執行延遲
                if delay_sec > 0:
                    self._safe_delay(delay_sec)

            self.log("==========================================")
            self.log("[Run One] 單組命令測試完成！")
            self.log("==========================================")

        finally:
            self.is_batch_running = False
            self.stop_requested = False
            self.update_ui_state(preserve_batch_actions=True)

    def run_all(self):
        if not self.dev:
            return

        checked_rows = self._get_checked_groups_for_run_all()

        actions = self._get_selected_batch_actions()
        if not actions:
            wx.MessageBox(
                "請至少勾選一個要執行的項目 (Set/Get Feature/Report)！", "未選擇項目", wx.OK | wx.ICON_WARNING, self
            )
            return

        try:
            delay_ms = int(self.action_delay_input.GetValue().strip())
            if delay_ms < 0:
                raise ValueError
            delay_sec = delay_ms / 1000.0
        except ValueError:
            wx.MessageBox("請輸入有效的延遲時間 (0 或正整數毫秒)！", "輸入錯誤", wx.OK | wx.ICON_WARNING, self)
            return

        total = sum(len(row["commands"]) for row in checked_rows)
        self.stop_requested = False
        self.is_batch_running = True
        self._reset_all_dynamic_combos_to_placeholder()
        self.update_ui_state(preserve_batch_actions=True)

        self.log("==========================================")
        # 整個 Run All 開始前統一清除一次
        self._clear_airoha_extra_packets_if_needed()

        self.log(
            f"[Run All] 開始執行已勾選分類 ({len(checked_rows)} 組、共 {total} 項命令，間隔 delay={delay_ms}ms)..."
        )
        self.log("==========================================")

        executed_count = 0
        aborted = False

        try:
            for row in checked_rows:
                if self.stop_requested or not self.dev:
                    aborted = True
                    break

                # 每次切換到新的分類前，先將其他分類 ComboBox 歸零
                for other_row in self.dynamic_cmd_rows:
                    if other_row is not row and other_row["combo"].GetCount() > 0:
                        other_row["combo"].SetSelection(0)

                cmd_type = row["type"]
                combo: wx.ComboBox = row["combo"]
                commands: list[dict[str, str]] = row["commands"]

                self.log(f"--- 分類 [{cmd_type}] 開始執行 (共 {len(commands)} 項) ---")

                for idx, cmd_item in enumerate(commands):
                    if self.stop_requested or not self.dev:
                        aborted = True
                        break

                    name = cmd_item["command_name"]
                    hex_str = cmd_item["command_hex"]
                    executed_count += 1

                    self.log(f">>> [{executed_count}/{total}] [{cmd_type}] 執行命令: {name} (delay={delay_ms}ms)")

                    # index 0 為提示文字，實際命令從 index 1 開始
                    combo.SetSelection(idx + 1)
                    self.active_single_cmd = (cmd_type, name, hex_str)
                    self.hex_input.SetValue(hex_str)
                    wx.Yield()

                    for act_name, act_func in actions:
                        if self.stop_requested or not self.dev:
                            aborted = True
                            break

                        act_func()
                        wx.Yield()

                        if delay_sec > 0:
                            self._safe_delay(delay_sec)

                    if aborted:
                        self.log("==========================================")
                        self.log(f"[Run All] 已依照請求完成第 {executed_count} 項命令後安全停止！")
                        break

                if aborted:
                    break
        finally:
            self._reset_all_dynamic_combos_to_placeholder()
            self.is_batch_running = False
            self.stop_requested = False
            self.update_ui_state(preserve_batch_actions=True)

        self.log("==========================================")
        if aborted:
            self.log(f"[Run All] 批次命令已手動中斷！(共完成 {executed_count}/{total} 項命令)")
        else:
            self.log(f"[Run All] 批次命令測試完成！(共執行 {executed_count} 項命令)")
        self.log("==========================================")

    def refresh_devices(self):
        self.device_combo.Clear()
        raw_list = hid.enumerate()

        if not raw_list:
            self.device_combo.Append("未找到任何 HID 裝置")
            self.device_combo.SetSelection(0)
            self.log("[系統] 未偵測到任何 USB HID 裝置。")
            return

        # 1. Mask 過濾 Unknown 裝置
        self.device_info_list = []
        for dev in raw_list:
            prod = dev.get("product_string")
            mfg = dev.get("manufacturer_string")

            # 若無名稱字串或全是空白，則視為 Unknown 裝置予以 Mask
            if not prod and not mfg:
                continue

            self.device_info_list.append(dev)

        if not self.device_info_list:
            self.device_combo.Append("未找到具名的 HID 裝置 (已過濾 Unknown)")
            self.device_combo.SetSelection(0)
            self.log("[系統] 掃描完成，但所有裝置皆為 Unknown 並已自動過濾。")
            return

        # 2. 依 VID -> PID -> Product String 排序
        self.device_info_list.sort(
            key=lambda d: (
                d.get("vendor_id", 0),
                d.get("product_id", 0),
                (d.get("product_string") or "").lower(),
            )
        )

        # 3. 填入 ComboBox 介面
        for dev in self.device_info_list:
            vid = f"{dev['vendor_id']:04X}"
            pid = f"{dev['product_id']:04X}"
            mfg = dev.get("manufacturer_string") or "Unknown"
            prod = dev.get("product_string") or "Unknown"

            path = dev.get("path")
            if isinstance(path, bytes):
                path_str = path.decode("utf-8", errors="ignore")
            else:
                path_str = str(path)

            i_len, o_len, f_len = get_hid_report_lengths(path_str)
            display_str = f"[{vid}, {pid}] (I={i_len}, O={o_len}, F={f_len}) | {prod} ({mfg})"
            self.device_combo.Append(display_str)

        self.device_combo.SetSelection(0)
        masked_count = len(raw_list) - len(self.device_info_list)
        self.log(
            f"[系統] 掃描完成：共 {len(self.device_info_list)} 個有效 HID 裝置 "
            f"(已排序，已自動遮罩 {masked_count} 個 Unknown 裝置)。"
        )

    def toggle_connect(self):
        if self.dev is None:
            idx = self.device_combo.GetSelection()
            if idx < 0 or not self.device_info_list:
                wx.MessageBox("請先選擇有效的 USB 裝置！", "警告", wx.OK | wx.ICON_WARNING, self)
                return

            target_dev = self.device_info_list[idx]
            try:
                path = target_dev["path"]
                path_str = path.decode("utf-8", errors="ignore") if isinstance(path, bytes) else str(path)

                i_len, o_len, f_len = get_hid_report_lengths(path_str)

                # 若三個 Report 長度皆為 0，則拒絕連線
                if i_len == 0 and o_len == 0 and f_len == 0:
                    self.log("[錯誤] 拒絕連線：該裝置宣告之 Input/Output/Feature 長度皆為 0！")
                    wx.MessageBox(
                        "該裝置宣告之 Input/Output/Feature 長度皆為 0，無法進行傳輸！",
                        "拒絕連線",
                        wx.OK | wx.ICON_WARNING,
                        self,
                    )
                    return

                self.dev_caps_i_len = i_len
                self.dev_caps_o_len = o_len
                self.dev_caps_f_len = f_len

                self.dev = hid.device()
                self.dev.open_path(path)
                self.dev.set_nonblocking(True)
                self.connected_path = path

                # 通知監控 Thread 當前連線的裝置路徑
                if self.monitor_thread:
                    self.monitor_thread.set_target_path(self.connected_path)

                self.log(f"[連線] 成功連接至: VID={target_dev['vendor_id']:04X}&PID={target_dev['product_id']:04X}")
                self.log(f"[連線] 裝置預設封包長度 -> Input={i_len}, Output={o_len}, Feature={f_len}")

                self.input_label.SetLabel(f"HEX 資料長度上限 (Bytes) -> Input={i_len}, Output={o_len}, Feature={f_len}")

                self.connect_btn.SetLabel("Disconnect")
                self.device_combo.Enable(False)
                self.refresh_btn.Enable(False)

            except Exception as e:
                self.log(f"[錯誤] 連接失敗: {str(e)}")
                wx.MessageBox(f"無法連接至該裝置:\n{e}", "錯誤", wx.OK | wx.ICON_ERROR, self)
                self.dev = None
                self.connected_path = None
                self.dev_caps_i_len = 0
                self.dev_caps_o_len = 0
                self.dev_caps_f_len = 0
        else:
            self.stop_interrupt_monitor(log_msg=False, reopen_dev=False)

            if self.monitor_thread:
                self.monitor_thread.clear_target_path()

            try:
                if self.dev:
                    self.dev.close()
            except Exception:
                pass
            self.dev = None
            self.connected_path = None
            self.dev_caps_i_len = 0
            self.dev_caps_o_len = 0
            self.dev_caps_f_len = 0
            self.log("[連線] 已中斷裝置連接。")
            self.connect_btn.SetLabel("Connect")
            self.device_combo.Enable(True)
            self.refresh_btn.Enable(True)
            self.input_label.SetLabel("HEX 資料輸入 (未滿長度自動補 0x00，超過則阻擋)")

        self.update_ui_state()

    # ---------------------------------------------------------------------------
    # 解析並驗證傳送的封包 (長度超過直接阻擋，未滿則自動補 0x00)
    # ---------------------------------------------------------------------------
    def _prepare_payload(self, target_len, override_report_id=None):
        if target_len <= 0:
            raise ValueError("該裝置不支援此 Report 類型 (宣告長度為 0 Bytes)！")

        raw_text = re.sub(r"\s+", "", self.hex_input.GetValue())

        if not raw_text:
            raise ValueError("HEX 輸入欄位為空，請填入有效資料！")

        try:
            parsed_bytes = bytearray(bytes.fromhex(raw_text))
        except ValueError:
            raise ValueError("請輸入有效的 HEX 字串（例如：00 01 02 ...）！")

        if override_report_id is not None and len(parsed_bytes) > 0:
            parsed_bytes[0] = override_report_id

        # 若超過裝置預設長度：嚴格阻擋並丟出例外，拒絕發送無效/不完整封包
        if len(parsed_bytes) > target_len:
            raise ValueError(
                f"輸入資料長度 ({len(parsed_bytes)} Bytes) 已超過裝置預設長度 ({target_len} Bytes)！\n"
                f"為維護 Protocol 完整性，拒絕自動裁切並停止發送。"
            )

        # 若未滿預設長度：自動向後補 0x00 填滿至裝置預設長度
        padded_bytes = bytes(parsed_bytes).ljust(target_len, b"\x00")
        return padded_bytes

    def set_feature(self, clear_airoha=True):
        if not self.dev:
            return

        try:
            if clear_airoha:
                self._clear_airoha_extra_packets_if_needed()

            payload = self._prepare_payload(self.dev_caps_f_len)
            report_id = payload[0]

            bytes_written = self.dev.send_feature_report(payload)
            if bytes_written > 0:
                title = (
                    f"[TX] Set Feature 傳送成功 (Report ID: 0x{report_id:02X}, "
                    f"長度: {bytes_written}/{self.dev_caps_f_len} Bytes):"
                )
                self.log_payload(title, payload, self.dev_caps_f_len, direction="->")
            else:
                self.log("[錯誤] Set Feature 傳送失敗。")

        except Exception as e:
            self.log(f"[錯誤] Set Feature 操作失敗: {str(e)}")
            if "write" in str(e).lower() or "device" in str(e).lower():
                self.handle_unexpected_disconnect()
            else:
                wx.MessageBox(str(e), "長度驗證失敗", wx.OK | wx.ICON_WARNING, self)

    def get_feature(self, clear_airoha=False):
        if not self.dev:
            return

        try:
            if clear_airoha:
                self._clear_airoha_extra_packets_if_needed()

            payload = self._prepare_payload(self.dev_caps_f_len)
            report_id = payload[0]

            target_len = self.dev_caps_f_len
            response = self.dev.get_feature_report(report_id, target_len)

            if response:
                recv_bytes = bytes(response)
                title = (
                    f"[RX] Get Feature 接收成功 (Report ID: 0x{report_id:02X}, "
                    f"長度: {len(recv_bytes)}/{self.dev_caps_f_len} Bytes):"
                )
                self.log_payload(title, recv_bytes, self.dev_caps_f_len, direction="<-")
            else:
                self.log(f"[警告] 未收到來自裝置的 Get Feature 回應 (Report ID: 0x{report_id:02X})。")

        except Exception as e:
            self.log(f"[錯誤] Get Feature 操作失敗: {str(e)}")
            if "read" in str(e).lower() or "device" in str(e).lower():
                self.handle_unexpected_disconnect()
            else:
                wx.MessageBox(str(e), "長度驗證失敗", wx.OK | wx.ICON_WARNING, self)

    def set_report(self, clear_airoha=True):
        if not self.dev:
            return

        try:
            if clear_airoha:
                self._clear_airoha_extra_packets_if_needed()

            payload = self._prepare_payload(self.dev_caps_o_len)
            report_id = payload[0]

            bytes_written = self.dev.write(payload)
            if bytes_written > 0:
                title = (
                    f"[TX] Set Report 傳送成功 (Report ID: 0x{report_id:02X}, "
                    f"長度: {bytes_written}/{self.dev_caps_o_len} Bytes):"
                )
                self.log_payload(title, payload, self.dev_caps_o_len, direction="->")
            else:
                self.log("[錯誤] Set Report 傳送失敗。")

        except Exception as e:
            self.log(f"[錯誤] Set Report 操作失敗: {str(e)}")
            if "write" in str(e).lower() or "device" in str(e).lower():
                self.handle_unexpected_disconnect()
            else:
                wx.MessageBox(str(e), "長度驗證失敗", wx.OK | wx.ICON_WARNING, self)

    def get_report(self, clear_airoha=False):
        if not self.connected_path:
            return

        try:
            if clear_airoha:
                self._clear_airoha_extra_packets_if_needed()

            target_report_id = None

            if self.chk_auto_convert.IsChecked():
                id_hex_str = self.get_report_id_input.GetValue().strip()
                if not id_hex_str:
                    wx.MessageBox(
                        "「自動 Report ID 轉換」已啟用，請在 Report ID 輸入框填寫數值（不可留空）！",
                        "輸入錯誤",
                        wx.OK | wx.ICON_WARNING,
                        self,
                    )
                    return
                try:
                    target_report_id = int(id_hex_str, 16)
                except ValueError:
                    wx.MessageBox(
                        f"無效的 Report ID HEX 數值: '{id_hex_str}'，請輸入 HEX 格式（例如 07 或 08）！",
                        "輸入錯誤",
                        wx.OK | wx.ICON_WARNING,
                        self,
                    )
                    return

            request_bytes = self._prepare_payload(self.dev_caps_i_len, override_report_id=target_report_id)
            report_id = request_bytes[0]

            max_retries = 10 if self.chk_clear_airoha.IsChecked() else 1
            max_zero_retries = 9 if self.chk_clear_airoha.IsChecked() else 0
            zero_retry_count = 0
            retry_delay_sec = 0.1
            success = False
            res = b""
            recv_bytes = b""
            valid_sub_packets: list[bytes] = []
            has_5c_or_stale = False
            is_all_zero_buf = False
            cached_5b_pkt: bytes | None = None

            attempt = 0
            while attempt < max_retries:
                attempt += 1
                success, res = win32_get_input_report(self.connected_path, request_bytes, self.dev_caps_i_len)
                if not success or not isinstance(res, bytes):
                    break

                recv_bytes = res
                if not self.chk_clear_airoha.IsChecked():
                    break

                is_all_zero_buf = len(recv_bytes) <= 1 or all(b == 0 for b in recv_bytes[1:])
                valid_sub_packets = parse_airoha_stuck_packets(recv_bytes, extract_valid_response_only=True)
                has_payload_5b = any(len(pkt) > 7 for pkt in valid_sub_packets)
                if has_payload_5b:
                    cached_5b_pkt = next((pkt for pkt in valid_sub_packets if len(pkt) > 7), valid_sub_packets[0])
                    has_5c_or_stale = False
                    break

                has_5b_only = any(
                    recv_bytes[i] == 0x05 and recv_bytes[i + 1] == 0x5B for i in range(len(recv_bytes) - 1)
                )
                has_5c_event = any(
                    recv_bytes[i] == 0x05 and recv_bytes[i + 1] == 0x5C for i in range(len(recv_bytes) - 1)
                )
                has_5d_notify = any(
                    recv_bytes[i] == 0x05 and recv_bytes[i + 1] == 0x5D for i in range(len(recv_bytes) - 1)
                )
                has_stale_fragment = (
                    (not is_all_zero_buf)
                    and (not has_5b_only)
                    and (has_5c_event or has_5d_notify or not valid_sub_packets)
                )
                has_5c_or_stale = has_5c_event or has_stale_fragment

                can_retry_zero = False
                if is_all_zero_buf:
                    if zero_retry_count < max_zero_retries:
                        zero_retry_count += 1
                        can_retry_zero = True

                should_retry = (attempt < max_retries) and (
                    has_5b_only or has_stale_fragment or (is_all_zero_buf and can_retry_zero)
                )
                if should_retry:
                    if is_all_zero_buf:
                        reason = f"全零緩衝區 (第 {zero_retry_count}/{max_zero_retries} 次，裝置尚未吐出 0x5B)"
                    elif has_5b_only:
                        reason = "不完整/無 payload 的 0x5B 回應"
                    else:
                        reason = "0x5C 事件/殘留緩衝"
                    self.log(
                        f"[Get Report Retry] 第 {attempt} 次收到{reason}，將於 "
                        f"{int(retry_delay_sec * 1000)}ms 後排空 0x5C/0x5D 並重試..."
                    )
                    wx.Yield()
                    time.sleep(retry_delay_sec)
                    self._clear_airoha_extra_packets_if_needed()

            if success:
                # 告訴靜態分析器此時 res 必為 bytes
                assert isinstance(res, bytes)
                if not valid_sub_packets and cached_5b_pkt is not None:
                    valid_sub_packets = [cached_5b_pkt]

                ret_report_id = recv_bytes[0] if len(recv_bytes) > 0 else 0x00

                # 檢查收到的原始資料中是否包含 0x5B (正牌 Response)
                has_5b_response = any(
                    recv_bytes[i] == 0x05 and recv_bytes[i + 1] == 0x5B for i in range(len(recv_bytes) - 1)
                ) or bool(valid_sub_packets)

                # 只有勾選清除 Airoha 系統類通知封包時才進行切開與狀態判斷
                if self.chk_clear_airoha.IsChecked():
                    if not has_5b_response:
                        if is_all_zero_buf:
                            self.log("[警告] 緩衝區全零，尚未吐出 0x5B 回應；請稍後重試或檢查裝置佇列。")
                        elif has_5c_or_stale:
                            self.log("[警告] 收到 0x5C 事件或殘留緩衝，尚未吐出 0x5B 回應；請稍後重試或檢查裝置佇列。")
                        elif any(
                            recv_bytes[i] == 0x05 and recv_bytes[i + 1] == 0x5D for i in range(len(recv_bytes) - 1)
                        ):
                            self.log("[警告] 未收到代表正確回應的 0x5B 封包！請檢查目標裝置是否已進入睡眠或斷線。")

                    if valid_sub_packets:
                        for idx, sub_pkt in enumerate(valid_sub_packets, 1):
                            sub_type = sub_pkt[4] if len(sub_pkt) > 4 else 0x00
                            title = (
                                f"[RX] Get Report 回應 RACE 封包(已剖析) #{idx} "
                                f"(RACE Type: 0x{sub_type:02X}, 長度: {len(sub_pkt)} Bytes):"
                            )
                            self.log_payload(title, sub_pkt, len(sub_pkt), direction="<-")
                    else:
                        title = (
                            f"[RX] Get Report 接收成功 (Request ID: 0x{report_id:02X}, "
                            f"Response ID: 0x{ret_report_id:02X}, 長度: {len(recv_bytes)}/{self.dev_caps_i_len} Bytes):"
                        )
                        self.log_payload(title, recv_bytes, self.dev_caps_i_len, direction="<-")
                else:
                    title = (
                        f"[RX] Get Report 接收成功 (Request ID: 0x{report_id:02X}, "
                        f"Response ID: 0x{ret_report_id:02X}, 長度: {len(recv_bytes)}/{self.dev_caps_i_len} Bytes):"
                    )
                    self.log_payload(title, recv_bytes, self.dev_caps_i_len, direction="<-")

            else:
                # 正確列出 Win32 API 傳回的具體 Error Message / Code
                self.log(f"[錯誤] Get Report 失敗: {res}")

        except Exception as e:
            self.log(f"[錯誤] Get Report 操作失敗: {str(e)}")
            if "device" in str(e).lower() or "handle" in str(e).lower():
                self.handle_unexpected_disconnect()
            else:
                wx.MessageBox(str(e), "長度驗證失敗", wx.OK | wx.ICON_WARNING, self)

    def on_close(self, event):
        self.stop_interrupt_monitor(log_msg=False, reopen_dev=False)

        if self.monitor_thread:
            self.monitor_thread.stop()

        if self.dev:
            try:
                self.dev.close()
            except Exception:
                pass
        self.Destroy()


# ---------------------------------------------------------------------------
# 主程式進入點
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    myappid = "neilxia.usbhidtool.wx.1.3.8"
    app_version = extract_version_from_appid(myappid)

    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
    except Exception:
        pass

    app = wx.App(False)
    frame = USBHIDFrame(app_version=app_version)

    icon_path = get_resource_path("usb_hid_tool.ico")
    if icon_path.exists():
        icon = wx.Icon(str(icon_path), wx.BITMAP_TYPE_ICO)
        frame.SetIcon(icon)

    frame.Show()
    app.MainLoop()
