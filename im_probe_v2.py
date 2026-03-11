#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IM Probe v2.0 - Tencent Cloud IM Security Testing Tool

A security testing tool for Tencent Cloud IM service with modern PyQt6 GUI.

Features:
- Chat history viewer with bubble-style display
- Contact management (friends, recent contacts, user profiles)
- Group management (group list, info, members)
- Account tools (verify, online status, profile, kick)
- Batch operations (verify accounts, check online, send messages)
- Data export (JSON/Excel)

License: MIT
Author: IM Probe Team
Disclaimer: For authorized security testing only.
"""

import sys, json, time, random, zlib, hmac, hashlib, base64, threading, csv, os
from datetime import datetime
from urllib.request import Request, urlopen
from urllib.parse import urlencode
from urllib.error import HTTPError
import ssl

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QLineEdit, QFrame, QStackedWidget,
    QTreeWidget, QTreeWidgetItem, QListWidget, QListWidgetItem,
    QSplitter, QSpinBox, QFileDialog, QMessageBox, QGroupBox, QScrollArea,
    QTabWidget, QTableWidget, QTableWidgetItem, QHeaderView,
    QPlainTextEdit, QStatusBar
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread, QMetaObject, Q_ARG
from PyQt6.QtGui import QColor, QIcon, QPixmap

try:
    import openpyxl
    HAS_XLSX = True
except:
    HAS_XLSX = False

def resource_path(relative_path):
    """获取资源文件绝对路径，兼容开发环境和打包后环境"""
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

CURRENT_THEME = "DARK"

def get_theme():
    if CURRENT_THEME == "DARK":
        return {"bg":"#0D1117","bg_alt":"#161B22","card":"#21262D","border":"#30363D","text":"#E6EDF3","text_sub":"#8B949E","accent":"#58A6FF","accent_hover":"#79B8FF","purple":"#A371F7","green":"#3FB950","red":"#F85149","yellow":"#D29922","bubble_self":"#1F6FEB","bubble_other":"#30363D","input_bg":"#0D1117","scrollbar":"#30363D"}
    return {"bg":"#FFFFFF","bg_alt":"#F6F8FA","card":"#FFFFFF","border":"#D0D7DE","text":"#1F2328","text_sub":"#656D76","accent":"#0969DA","accent_hover":"#0550AE","purple":"#8250DF","green":"#1A7F37","red":"#CF222E","yellow":"#9A6700","bubble_self":"#0969DA","bubble_other":"#EAEEF2","input_bg":"#F6F8FA","scrollbar":"#D0D7DE"}

def toggle_theme():
    global CURRENT_THEME
    CURRENT_THEME = "LIGHT" if CURRENT_THEME == "DARK" else "DARK"

def ts_format(t):
    try: return datetime.fromtimestamp(int(t)).strftime("%Y-%m-%d %H:%M")
    except: return str(t)

def ts_short(t):
    try: return datetime.fromtimestamp(int(t)).strftime("%m/%d %H:%M")
    except: return ""

class TLSSig:
    def __init__(self, appid, key):
        self.appid = int(appid)
        self.key = key
    def gen(self, uid, expire=15552000):
        t = int(time.time())
        raw = f"TLS.identifier:{uid}\nTLS.sdkappid:{self.appid}\nTLS.time:{t}\nTLS.expire:{expire}\n"
        sig = base64.b64encode(hmac.new(self.key.encode(), raw.encode(), hashlib.sha256).digest()).decode()
        blob = json.dumps({"TLS.ver":"2.0","TLS.identifier":str(uid),"TLS.sdkappid":self.appid,"TLS.expire":expire,"TLS.time":t,"TLS.sig":sig}, separators=(",",":"))
        s = base64.b64encode(zlib.compress(blob.encode())).decode()
        return s.replace("+","*").replace("/","-").replace("=","_"), t, expire

class IMClient:
    BASE = "https://console.tim.qq.com/v4"
    def __init__(self):
        self.appid = ""
        self.key = ""
        self.usersig = ""
        self.admin = "administrator"
        self._connected = False
    def is_connected(self): return self._connected
    def connect(self, appid, key, admin="administrator"):
        self.appid = str(appid)
        self.key = key
        self.admin = admin
        self.usersig, ts, exp = TLSSig(appid, key).gen(admin)
        self._connected = True
        return ts, exp
    def _post(self, cmd, body=None):
        qs = urlencode({"sdkappid":self.appid,"identifier":self.admin,"usersig":self.usersig,"random":random.randint(0,2147483647),"contenttype":"json"})
        url = self.BASE + "/" + cmd + "?" + qs
        try:
            req = Request(url, json.dumps(body or {}).encode(), method="POST")
            req.add_header("Content-Type","application/json;charset=utf-8")
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return True, json.loads(urlopen(req, context=ctx, timeout=15).read().decode())
        except HTTPError as e:
            try: return False, json.loads(e.read().decode())
            except: return False, {"Error": str(e)}
        except Exception as e:
            return False, {"Error": str(e)}
    def account_check(self, uids): return self._post("im_open_login_svc/account_check", {"CheckItem":[{"UserID":u} for u in uids]})
    def query_online(self, uids): return self._post("openim/querystate", {"To_Account":uids,"IsNeedDetail":1})
    def get_profile(self, uids): return self._post("profile/portrait_get", {"To_Account":uids,"TagList":["Tag_Profile_IM_Nick","Tag_Profile_IM_Gender","Tag_Profile_IM_SelfSignature","Tag_Profile_IM_Image","Tag_Profile_IM_AllowType"]})
    def kick_user(self, uid): return self._post("im_open_login_svc/kick", {"Identifier":uid})
    def get_friends_all(self, uid): return self._post("sns/friend_get_all", {"From_Account":uid})
    def get_recent_contacts(self, uid): return self._post("recentcontact/get_list", {"From_Account":uid,"TimeStamp":0,"StartIndex":0,"TopTimeStamp":0,"TopStartIndex":0,"AssistFlags":7})
    def get_history(self, frm, to, cnt=100): return self._post("openim/admin_getroammsg", {"From_Account":frm,"To_Account":to,"MaxCnt":cnt,"MinTime":1000000000,"MaxTime":int(time.time())+60})
    def send_msg(self, to, text): return self._post("openim/sendmsg", {"SyncOtherMachine":2,"To_Account":to,"MsgRandom":random.randint(0,4294967295),"MsgBody":[{"MsgType":"TIMTextElem","MsgContent":{"Text":text}}]})
    def get_groups(self, limit=100): return self._post("group_open_http_svc/get_appid_group_list", {"Limit":limit,"Next":0})
    def get_group_info(self, gids): return self._post("group_open_http_svc/get_group_info", {"GroupIdList":gids,"ResponseFilter":{"GroupBaseInfoFilter":["Name","Owner_Account","CreateTime","MemberNum","Introduction"]}})
    def get_group_members(self, gid, offset=0, limit=100): return self._post("group_open_http_svc/get_group_member_list", {"GroupId":gid,"Limit":limit,"Offset":offset})

def get_stylesheet():
    t = get_theme()
    parts = [
        'QMainWindow, QWidget { background: ' + t['bg'] + '; color: ' + t['text'] + '; font-family: "Segoe UI", "Microsoft YaHei", sans-serif; }',
        'QFrame { background: transparent; }',
        'QFrame#card { background: ' + t['card'] + '; border: 1px solid ' + t['border'] + '; border-radius: 8px; }',
        'QFrame#panel { background: ' + t['bg_alt'] + '; }',
        'QLabel { color: ' + t['text'] + '; background: transparent; }',
        'QPushButton { background: ' + t['accent'] + '; color: white; border: none; border-radius: 6px; padding: 8px 16px; font-weight: bold; }',
        'QPushButton:hover { background: ' + t['accent_hover'] + '; }',
        'QPushButton#danger { background: ' + t['red'] + '; }',
        'QPushButton#success { background: ' + t['green'] + '; }',
        'QPushButton#purple { background: ' + t['purple'] + '; }',
        'QPushButton#secondary { background: ' + t['card'] + '; color: ' + t['text'] + '; border: 1px solid ' + t['border'] + '; }',
        'QPushButton#secondary:hover { background: ' + t['border'] + '; }',
        'QLineEdit, QTextEdit, QPlainTextEdit { background: ' + t['input_bg'] + '; color: ' + t['text'] + '; border: 1px solid ' + t['border'] + '; border-radius: 6px; padding: 8px; }',
        'QLineEdit:focus { border: 1px solid ' + t['accent'] + '; }',
        'QTreeWidget, QListWidget, QTableWidget { background: ' + t['card'] + '; color: ' + t['text'] + '; border: 1px solid ' + t['border'] + '; border-radius: 6px; }',
        'QTreeWidget::item:selected, QListWidget::item:selected { background: ' + t['accent'] + '; color: white; }',
        'QHeaderView::section { background: ' + t['bg_alt'] + '; color: ' + t['text'] + '; padding: 8px; border: none; border-bottom: 1px solid ' + t['border'] + '; font-weight: bold; }',
        'QScrollBar:vertical { background: ' + t['bg_alt'] + '; width: 10px; border-radius: 5px; }',
        'QScrollBar::handle:vertical { background: ' + t['scrollbar'] + '; border-radius: 5px; min-height: 30px; }',
        'QSplitter::handle { background: ' + t['border'] + '; }',
        'QSpinBox { background: ' + t['input_bg'] + '; color: ' + t['text'] + '; border: 1px solid ' + t['border'] + '; border-radius: 6px; padding: 6px; }',
        'QGroupBox { color: ' + t['text'] + '; border: 1px solid ' + t['border'] + '; border-radius: 8px; margin-top: 12px; padding-top: 12px; font-weight: bold; }',
        'QTabWidget::pane { border: 1px solid ' + t['border'] + '; border-radius: 8px; background: ' + t['bg'] + '; }',
        'QTabBar::tab { background: ' + t['bg_alt'] + '; color: ' + t['text_sub'] + '; padding: 10px 20px; border-top-left-radius: 8px; border-top-right-radius: 8px; }',
        'QTabBar::tab:selected { background: ' + t['card'] + '; color: ' + t['accent'] + '; font-weight: bold; }',
        'QStatusBar { background: ' + t['bg_alt'] + '; color: ' + t['text_sub'] + '; border-top: 1px solid ' + t['border'] + '; }',
        'QScrollArea { border: none; background: transparent; }',
    ]
    return '\n'.join(parts)

class TopBar(QFrame):
    connect_clicked = pyqtSignal(str, str, str)
    theme_toggled = pyqtSignal()
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("panel")
        self.setFixedHeight(70)
        self._init_ui()
    def _init_ui(self):
        t = get_theme()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 10, 20, 10)
        title = QLabel("IM探针 v2.0")
        title.setStyleSheet('font-size: 22px; font-weight: bold; color: ' + t['accent'] + ';')
        layout.addWidget(title)
        layout.addSpacing(30)
        self.inputs = {}
        for label, key, width, is_pwd in [("AppID","appid",130,False),("SecretKey","key",320,True),("管理员","admin",150,False)]:
            lbl = QLabel(label + ":")
            lbl.setStyleSheet('color: ' + t['text_sub'] + '; font-size: 12px;')
            layout.addWidget(lbl)
            inp = QLineEdit()
            inp.setFixedWidth(width)
            inp.setEchoMode(QLineEdit.EchoMode.Password if is_pwd else QLineEdit.EchoMode.Normal)
            if key == "admin": inp.setText("administrator")
            self.inputs[key] = inp
            layout.addWidget(inp)
            layout.addSpacing(10)
        self.btn_connect = QPushButton("连接")
        self.btn_connect.setFixedSize(110, 38)
        self.btn_connect.clicked.connect(self._on_connect)
        layout.addWidget(self.btn_connect)
        self.status_label = QLabel("未连接")
        self.status_label.setStyleSheet('color: ' + t['red'] + '; font-size: 12px; margin-left: 10px; font-weight: bold;')
        layout.addWidget(self.status_label)
        layout.addStretch()
        self.btn_theme = QPushButton("主题")
        self.btn_theme.setObjectName("secondary")
        self.btn_theme.setFixedSize(90, 38)
        self.btn_theme.clicked.connect(lambda: self.theme_toggled.emit())
        layout.addWidget(self.btn_theme)
    def _on_connect(self):
        self.connect_clicked.emit(self.inputs['appid'].text().strip(), self.inputs['key'].text().strip(), self.inputs['admin'].text().strip() or "administrator")
    def set_connected(self, connected):
        t = get_theme()
        self.status_label.setText("已连接" if connected else "未连接")
        self.status_label.setStyleSheet('color: ' + (t['green'] if connected else t['red']) + '; font-size: 12px; margin-left: 10px; font-weight: bold;')

class SideNav(QFrame):
    nav_changed = pyqtSignal(str)
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("panel")
        self.setFixedWidth(220)
        self._init_ui()
    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 20, 10, 20)
        layout.setSpacing(5)
        self.nav_buttons = {}
        for key, label in [("chat","聊天记录"),("contacts","联系人"),("groups","群组"),("account","账号工具"),("batch","批量操作"),("export","数据导出")]:
            btn = QPushButton(label)
            btn.setObjectName("secondary")
            btn.setFixedHeight(42)
            btn.clicked.connect(lambda checked, k=key: self.nav_changed.emit(k))
            layout.addWidget(btn)
            self.nav_buttons[key] = btn
        layout.addStretch()
        grp = QGroupBox("目标")
        gl = QVBoxLayout(grp)
        self.inputs = {}
        for label, key in [("用户ID","uid"),("对方账号","peer"),("群组ID","group")]:
            gl.addWidget(QLabel(label))
            inp = QLineEdit()
            self.inputs[key] = inp
            gl.addWidget(inp)
        layout.addWidget(grp)
    def get_input(self, key): return self.inputs.get(key, QLineEdit()).text().strip()
    def set_input(self, key, val):
        if key in self.inputs: self.inputs[key].setText(val)
    def highlight(self, active):
        t = get_theme()
        for k, btn in self.nav_buttons.items():
            if k == active:
                btn.setStyleSheet('background: ' + t['accent'] + '; color: white; border: none;')
            else:
                btn.setStyleSheet('background: ' + t['card'] + '; color: ' + t['text'] + '; border: 1px solid ' + t['border'] + ';')

class ChatPage(QWidget):
    history_loaded = pyqtSignal(bool, dict, str, str)
    message_sent = pyqtSignal(bool, dict, str, str)
    
    def __init__(self, client, sidebar, status_bar, parent=None):
        super().__init__(parent)
        self.client = client
        self.sidebar = sidebar
        self.status_bar = status_bar
        self._messages_cache = []
        self._init_ui()
        self.history_loaded.connect(self._on_history_loaded_ui)
        self.message_sent.connect(self._on_msg_sent_ui)
    def _init_ui(self):
        t = get_theme()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        header = QHBoxLayout()
        title = QLabel("聊天记录")
        title.setStyleSheet('font-size: 18px; font-weight: bold;')
        header.addWidget(title)
        header.addStretch()
        header.addWidget(QLabel("数量:"))
        self.spin_count = QSpinBox()
        self.spin_count.setRange(1, 1000)
        self.spin_count.setValue(100)
        self.spin_count.setFixedWidth(80)
        header.addWidget(self.spin_count)
        self.btn_load = QPushButton("加载记录")
        self.btn_load.clicked.connect(self._load_history)
        header.addWidget(self.btn_load)
        layout.addLayout(header)
        self.info_label = QLabel("加载两个用户之间的聊天记录")
        self.info_label.setStyleSheet('color: ' + t['text_sub'] + '; padding: 10px; background: ' + t['card'] + '; border-radius: 6px;')
        layout.addWidget(self.info_label)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.chat_widget = QWidget()
        self.chat_layout = QVBoxLayout(self.chat_widget)
        self.chat_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.chat_layout.setSpacing(10)
        self.scroll.setWidget(self.chat_widget)
        layout.addWidget(self.scroll, 1)
        send_bar = QHBoxLayout()
        self.input_msg = QLineEdit()
        self.input_msg.setPlaceholderText("发送给对方账号的消息...")
        self.input_msg.returnPressed.connect(self._send_message)
        send_bar.addWidget(self.input_msg, 1)
        self.btn_send = QPushButton("发送")
        self.btn_send.setObjectName("purple")
        self.btn_send.setFixedWidth(100)
        self.btn_send.clicked.connect(self._send_message)
        send_bar.addWidget(self.btn_send)
        layout.addLayout(send_bar)
    def _load_history(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        frm = self.sidebar.get_input('uid')
        to = self.sidebar.get_input('peer')
        cnt = self.spin_count.value()
        if not frm or not to:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID和对方账号")
            return
        self.status_bar.showMessage("正在加载聊天记录: " + frm + " <-> " + to + "...")
        self.btn_load.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_history(frm, to, cnt)
                self.history_loaded.emit(ok, r, frm, to)
            except Exception as e:
                self.history_loaded.emit(False, {"Error": str(e)}, frm, to)
        threading.Thread(target=worker, daemon=True).start()
    def _on_history_loaded_ui(self, ok, r, frm, to):
        self.btn_load.setEnabled(True)
        while self.chat_layout.count():
            item = self.chat_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        QApplication.processEvents()
        if not ok or r.get("ActionStatus") in ("FAIL", "Fail"):
            self._add_msg("系统", "错误: " + r.get('ErrorInfo', '加载失败'), "", False, True)
            self.status_bar.showMessage(r.get("ErrorInfo", "加载失败"))
            return
        msgs = r.get("MsgList", [])
        if not msgs:
            self._add_msg("系统", "暂无消息记录", "", False, True)
            self.status_bar.showMessage("暂无消息记录")
            return
        msgs.sort(key=lambda m: m.get("MsgTimestamp", 0))
        self._messages_cache = msgs
        self.info_label.setText("  " + frm + " <-> " + to + " | " + str(len(msgs)) + " 条消息")
        prev_day = ""
        for i, msg in enumerate(msgs):
            sender = msg.get("From_Account", "")
            stamp = msg.get("MsgTimestamp", 0)
            body = msg.get("MsgBody", [])
            is_self = (sender == frm)
            day = datetime.fromtimestamp(stamp).strftime("%Y年%m月%d日")
            if day != prev_day:
                prev_day = day
                self._add_date_divider(day)
            parts = []
            for b in body:
                mt = b.get("MsgType", "")
                mc = b.get("MsgContent", {})
                if mt == "TIMTextElem": parts.append(mc.get("Text", ""))
                elif mt == "TIMImageElem": parts.append("[图片]")
                elif mt == "TIMSoundElem": parts.append("[语音]")
                elif mt == "TIMVideoFileElem": parts.append("[视频]")
                elif mt == "TIMFaceElem": parts.append("[表情]")
                elif mt == "TIMLocationElem": parts.append("[位置]")
                else: parts.append("[" + mt + "]")
            text = "\n".join(parts) or "(空)"
            self._add_msg(sender, text, ts_short(stamp), is_self)
            if i % 50 == 0:
                QApplication.processEvents()
        self.status_bar.showMessage("已加载 " + str(len(msgs)) + " 条消息")
        QApplication.processEvents()
        self.scroll.verticalScrollBar().setValue(self.scroll.verticalScrollBar().maximum())
    def _add_date_divider(self, date_str):
        t = get_theme()
        divider = QFrame()
        h_layout = QHBoxLayout(divider)
        h_layout.setContentsMargins(0, 10, 0, 10)
        left_line = QFrame()
        left_line.setFrameShape(QFrame.Shape.HLine)
        left_line.setStyleSheet('background: ' + t['border'] + '; border: none; max-height: 1px;')
        h_layout.addWidget(left_line, 1)
        date_lbl = QLabel(date_str)
        date_lbl.setStyleSheet('color: ' + t['text_sub'] + '; font-size: 11px; padding: 0 10px;')
        h_layout.addWidget(date_lbl)
        right_line = QFrame()
        right_line.setFrameShape(QFrame.Shape.HLine)
        right_line.setStyleSheet('background: ' + t['border'] + '; border: none; max-height: 1px;')
        h_layout.addWidget(right_line, 1)
        self.chat_layout.addWidget(divider)
    def _add_msg(self, sender, text, time_str, is_self, is_system=False):
        t = get_theme()
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(10, 2, 10, 2)
        row_layout.setSpacing(8)
        if is_system:
            msg_frame = QFrame()
            msg_frame.setStyleSheet('background: ' + t['border'] + '; border-radius: 8px; padding: 8px;')
            msg_layout = QVBoxLayout(msg_frame)
            msg_layout.setContentsMargins(12, 8, 12, 8)
            lbl = QLabel(text)
            lbl.setStyleSheet('color: ' + t['text_sub'] + '; font-size: 12px;')
            lbl.setWordWrap(True)
            msg_layout.addWidget(lbl)
            row_layout.addStretch()
            row_layout.addWidget(msg_frame)
            row_layout.addStretch()
        else:
            avatar_text = sender[-2:] if len(sender) >= 2 else sender[:2]
            avatar_bg = t['accent'] if is_self else t['purple']
            avatar = QLabel(avatar_text)
            avatar.setFixedSize(36, 36)
            avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
            avatar.setStyleSheet('background: ' + avatar_bg + '; color: white; border-radius: 18px; font-weight: bold; font-size: 12px;')
            bubble = QFrame()
            bg_color = t['bubble_self'] if is_self else t['bubble_other']
            text_color = 'white' if is_self else t['text']
            bubble.setStyleSheet('background: ' + bg_color + '; border-radius: 12px;')
            bubble_layout = QVBoxLayout(bubble)
            bubble_layout.setContentsMargins(12, 8, 12, 8)
            bubble_layout.setSpacing(4)
            header = QHBoxLayout()
            sender_lbl = QLabel(sender[-10:] if len(sender) > 10 else sender)
            sender_lbl.setStyleSheet('font-weight: bold; color: ' + ('rgba(255,255,255,0.9)' if is_self else t['accent']) + '; font-size: 11px;')
            header.addWidget(sender_lbl)
            header.addStretch()
            if time_str:
                time_lbl = QLabel(time_str)
                time_lbl.setStyleSheet('font-size: 10px; color: ' + ('rgba(255,255,255,0.6)' if is_self else t['text_sub']) + ';')
                header.addWidget(time_lbl)
            bubble_layout.addLayout(header)
            text_lbl = QLabel(text)
            text_lbl.setWordWrap(True)
            text_lbl.setMaximumWidth(450)
            text_lbl.setStyleSheet('color: ' + text_color + '; font-size: 13px;')
            text_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            bubble_layout.addWidget(text_lbl)
            if is_self:
                row_layout.addStretch()
                time_side = QLabel(time_str)
                time_side.setStyleSheet('font-size: 10px; color: ' + t['text_sub'] + ';')
                time_side.setAlignment(Qt.AlignmentFlag.AlignBottom)
                row_layout.addWidget(time_side)
                row_layout.addWidget(bubble)
                row_layout.addWidget(avatar)
            else:
                row_layout.addWidget(avatar)
                row_layout.addWidget(bubble)
                time_side = QLabel(time_str)
                time_side.setStyleSheet('font-size: 10px; color: ' + t['text_sub'] + ';')
                time_side.setAlignment(Qt.AlignmentFlag.AlignBottom)
                row_layout.addWidget(time_side)
                row_layout.addStretch()
        self.chat_layout.addWidget(row)
    def _send_message(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        to = self.sidebar.get_input('peer')
        msg = self.input_msg.text().strip()
        if not to or not msg:
            QMessageBox.warning(self, "提示", "请输入对方账号和消息")
            return
        self.status_bar.showMessage("正在发送消息至 " + to + "...")
        self.btn_send.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.send_msg(to, msg)
                status = r.get("ActionStatus", "")
                self.message_sent.emit(status == "OK", r, to, msg)
            except Exception as e:
                self.message_sent.emit(False, {"Error": str(e)}, to, msg)
        threading.Thread(target=worker, daemon=True).start()
    def _on_msg_sent_ui(self, ok, r, to, msg):
        self.btn_send.setEnabled(True)
        if ok:
            self.status_bar.showMessage("消息已发送至 " + to)
            self.input_msg.clear()
            self._add_msg("我", msg, datetime.now().strftime("%m/%d %H:%M"), True)
            self.scroll.verticalScrollBar().setValue(self.scroll.verticalScrollBar().maximum())
        else:
            self.status_bar.showMessage("发送失败: " + r.get('ErrorInfo', '未知错误'))
            QMessageBox.warning(self, "错误", "发送消息失败: " + r.get('ErrorInfo', '未知错误'))
    def get_cached_messages(self): return self._messages_cache
    def load_history_for(self, uid, peer):
        self.sidebar.set_input('uid', uid)
        self.sidebar.set_input('peer', peer)
        self._load_history()

class ContactsPage(QWidget):
    friends_loaded = pyqtSignal(bool, dict)
    recent_loaded = pyqtSignal(bool, dict)
    profile_loaded = pyqtSignal(bool, dict, str)
    load_chat_requested = pyqtSignal(str, str)  # uid, peer
    
    def __init__(self, client, sidebar, status_bar, parent=None):
        super().__init__(parent)
        self.client = client
        self.sidebar = sidebar
        self.status_bar = status_bar
        self._friends_cache = []
        self._init_ui()
        self.friends_loaded.connect(self._on_friends_loaded_ui)
        self.recent_loaded.connect(self._on_recent_loaded_ui)
        self.profile_loaded.connect(self._on_profile_loaded_ui)
    def _init_ui(self):
        t = get_theme()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        header = QHBoxLayout()
        title = QLabel("联系人")
        title.setStyleSheet('font-size: 18px; font-weight: bold;')
        header.addWidget(title)
        header.addStretch()
        self.btn_friends = QPushButton("全部好友")
        self.btn_friends.clicked.connect(self._load_friends)
        header.addWidget(self.btn_friends)
        self.btn_recent = QPushButton("最近联系人")
        self.btn_recent.setObjectName("purple")
        self.btn_recent.clicked.connect(self._load_recent)
        header.addWidget(self.btn_recent)
        self.btn_profile = QPushButton("获取资料")
        self.btn_profile.setObjectName("success")
        self.btn_profile.clicked.connect(self._get_profile)
        header.addWidget(self.btn_profile)
        self.btn_load_chat = QPushButton("加载聊天")
        self.btn_load_chat.clicked.connect(self._load_chat_from_contact)
        header.addWidget(self.btn_load_chat)
        layout.addLayout(header)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["账号", "备注/时间", "添加时间/类型", "来源"])
        self.tree.setColumnWidth(0, 200)
        self.tree.setColumnWidth(1, 150)
        self.tree.setColumnWidth(2, 150)
        self.tree.setColumnWidth(3, 150)
        self.tree.itemClicked.connect(self._on_item_click)
        self.tree.itemDoubleClicked.connect(self._on_item_double_click)
        layout.addWidget(self.tree)
        self.detail_label = QLabel("点击选择用户 | 双击加载聊天记录")
        self.detail_label.setStyleSheet('color: ' + t['text_sub'] + '; padding: 10px; background: ' + t['card'] + '; border-radius: 6px;')
        self.detail_label.setWordWrap(True)
        layout.addWidget(self.detail_label)
    def _load_friends(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        self.status_bar.showMessage("正在加载好友列表: " + uid + "...")
        self.btn_friends.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_friends_all(uid)
                self.friends_loaded.emit(ok, r)
            except Exception as e:
                self.friends_loaded.emit(False, {"Error": str(e)})
        threading.Thread(target=worker, daemon=True).start()
    def _on_friends_loaded_ui(self, ok, r):
        self.btn_friends.setEnabled(True)
        self.tree.clear()
        self._friends_cache = []
        if not ok:
            self.status_bar.showMessage(r.get("ErrorInfo", "加载好友失败"))
            return
        rows = r.get("UserDataItem", r.get("Friends", []))
        for item in rows:
            acc = item.get("To_Account", "")
            remark, add_t, src = "", "", ""
            for v in item.get("SnsProfileItem", item.get("ValueItem", [])):
                tag = v.get("Tag", "")
                val = v.get("Value", "")
                if "Remark" in tag: remark = str(val)
                if "AddTime" in tag: add_t = ts_format(val)
                if "AddSource" in tag: src = str(val).replace("AddSource_Type_", "")
            tree_item = QTreeWidgetItem([acc, remark or "-", add_t or "-", src or "-"])
            self.tree.addTopLevelItem(tree_item)
            self._friends_cache.append({"account": acc, "remark": remark, "add_time": add_t, "source": src})
        self.status_bar.showMessage("已加载 " + str(len(rows)) + " 位好友")
    def _load_recent(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        self.status_bar.showMessage("正在加载最近联系人: " + uid + "...")
        self.btn_recent.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_recent_contacts(uid)
                self.recent_loaded.emit(ok, r)
            except Exception as e:
                self.recent_loaded.emit(False, {"Error": str(e)})
        threading.Thread(target=worker, daemon=True).start()
    def _on_recent_loaded_ui(self, ok, r):
        self.btn_recent.setEnabled(True)
        self.tree.clear()
        if not ok:
            self.status_bar.showMessage(r.get("ErrorInfo", "加载最近联系人失败"))
            return
        rows = r.get("SessionItem", [])
        for item in rows:
            acc = item.get("To_Account", "")
            mt = ts_format(item.get("MsgTime", 0))
            top = "置顶" if item.get("TopFlag") else "-"
            tree_item = QTreeWidgetItem([acc, top, mt, "最近联系人"])
            self.tree.addTopLevelItem(tree_item)
        self.status_bar.showMessage("已加载 " + str(len(rows)) + " 个最近联系人")
    def _get_profile(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        self.status_bar.showMessage("正在获取资料: " + uid + "...")
        self.btn_profile.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_profile([uid])
                self.profile_loaded.emit(ok, r, uid)
            except Exception as e:
                self.profile_loaded.emit(False, {"Error": str(e)}, uid)
        threading.Thread(target=worker, daemon=True).start()
    def _on_profile_loaded_ui(self, ok, r, uid):
        self.btn_profile.setEnabled(True)
        t = get_theme()
        if not ok:
            self.detail_label.setText("错误: " + r.get('ErrorInfo', '失败'))
            self.detail_label.setStyleSheet('color: ' + t['red'] + '; padding: 10px; background: ' + t['card'] + '; border-radius: 6px;')
            return
        items = r.get("UserProfileItem", [])
        parts = []
        for item in items:
            for pf in item.get("ProfileItem", []):
                tag = pf.get("Tag", "").replace("Tag_Profile_IM_", "")
                val = pf.get("Value", "")
                if tag == "Gender": val = {"1": "男", "2": "女"}.get(str(val), val)
                parts.append(tag + ": " + str(val))
        self.detail_label.setText("  |  ".join(parts) if parts else "暂无资料")
        self.detail_label.setStyleSheet('color: ' + t['green'] + '; padding: 10px; background: ' + t['card'] + '; border-radius: 6px;')
        self.status_bar.showMessage("资料已加载: " + uid)
    def _on_item_click(self, item, column):
        uid = item.text(0)
        self.sidebar.set_input('uid', uid)
        self.sidebar.set_input('peer', uid)
        t = get_theme()
        self.detail_label.setText("已选择: " + uid + " | 双击加载聊天记录")
        self.detail_label.setStyleSheet('color: ' + t['accent'] + '; padding: 10px; background: ' + t['card'] + '; border-radius: 6px;')
    def _on_item_double_click(self, item, column):
        self._load_chat_from_contact()
    def _load_chat_from_contact(self):
        uid = self.sidebar.get_input('uid')
        peer = self.sidebar.get_input('peer')
        if not uid or not peer:
            QMessageBox.warning(self, "提示", "请先选择联系人")
            return
        self.load_chat_requested.emit(uid, peer)
    def get_cached_friends(self): return self._friends_cache

class GroupsPage(QWidget):
    groups_loaded = pyqtSignal(bool, dict)
    group_info_loaded = pyqtSignal(bool, dict, str)
    members_loaded = pyqtSignal(bool, dict, str)
    load_chat_requested = pyqtSignal(str, str)  # uid, peer
    
    def __init__(self, client, sidebar, status_bar, parent=None):
        super().__init__(parent)
        self.client = client
        self.sidebar = sidebar
        self.status_bar = status_bar
        self._groups_cache = []
        self._members_cache = []
        self._init_ui()
        self.groups_loaded.connect(self._on_groups_loaded_ui)
        self.group_info_loaded.connect(self._on_group_info_loaded_ui)
        self.members_loaded.connect(self._on_members_loaded_ui)
    def _init_ui(self):
        t = get_theme()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        header = QHBoxLayout()
        title = QLabel("群组")
        title.setStyleSheet('font-size: 18px; font-weight: bold;')
        header.addWidget(title)
        header.addStretch()
        self.btn_load = QPushButton("加载群组")
        self.btn_load.clicked.connect(self._load_groups)
        header.addWidget(self.btn_load)
        self.btn_info = QPushButton("群组详情")
        self.btn_info.setObjectName("purple")
        self.btn_info.clicked.connect(self._get_group_info)
        header.addWidget(self.btn_info)
        self.btn_members = QPushButton("成员列表")
        self.btn_members.setObjectName("success")
        self.btn_members.clicked.connect(self._get_members)
        header.addWidget(self.btn_members)
        layout.addLayout(header)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(QLabel("群组列表"))
        self.group_list = QListWidget()
        self.group_list.itemClicked.connect(self._on_group_select)
        left_layout.addWidget(self.group_list)
        splitter.addWidget(left_panel)
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        self.group_info_label = QLabel("选择群组查看详情")
        self.group_info_label.setStyleSheet('padding: 12px; background: ' + t['card'] + '; border-radius: 6px;')
        self.group_info_label.setWordWrap(True)
        right_layout.addWidget(self.group_info_label)
        self.members_table = QTableWidget()
        self.members_table.setColumnCount(3)
        self.members_table.setHorizontalHeaderLabels(["账号", "角色", "加入时间"])
        self.members_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.members_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.members_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.members_table.doubleClicked.connect(self._on_member_double_click)
        right_layout.addWidget(self.members_table)
        tip_label = QLabel("双击成员账号可加载聊天记录")
        tip_label.setStyleSheet('color: ' + t['text_sub'] + '; font-size: 11px; padding: 8px;')
        right_layout.addWidget(tip_label)
        splitter.addWidget(right_panel)
        splitter.setSizes([280, 700])
        layout.addWidget(splitter)
    def _load_groups(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        self.status_bar.showMessage("正在加载群组...")
        self.btn_load.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_groups()
                self.groups_loaded.emit(ok, r)
            except Exception as e:
                self.groups_loaded.emit(False, {'Error': str(e)})
        threading.Thread(target=worker, daemon=True).start()
    def _on_groups_loaded_ui(self, ok, r):
        self.btn_load.setEnabled(True)
        self.group_list.clear()
        self._groups_cache = []
        if not ok:
            self.status_bar.showMessage(r.get("ErrorInfo", "加载群组失败"))
            return
        groups = r.get("GroupIdList", [])
        for g in groups:
            gid = g.get("GroupId", "")
            self.group_list.addItem(gid)
            self._groups_cache.append(gid)
        self.status_bar.showMessage("已加载 " + str(len(groups)) + " 个群组")
    def _on_group_select(self, item):
        gid = item.text()
        self.sidebar.set_input('group', gid)
        self.status_bar.showMessage("已选择群组: " + gid)
    def _get_group_info(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        gid = self.sidebar.get_input('group')
        if not gid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入群组ID或从列表选择")
            return
        self.status_bar.showMessage("正在获取群组信息: " + gid + "...")
        self.btn_info.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_group_info([gid])
                self.group_info_loaded.emit(ok, r, gid)
            except Exception as e:
                self.group_info_loaded.emit(False, {'Error': str(e)}, gid)
        threading.Thread(target=worker, daemon=True).start()
    def _on_group_info_loaded_ui(self, ok, r, gid):
        self.btn_info.setEnabled(True)
        t = get_theme()
        if not ok:
            self.group_info_label.setText("错误: " + r.get('ErrorInfo', '失败'))
            self.group_info_label.setStyleSheet('color: ' + t['red'] + '; padding: 12px; background: ' + t['card'] + '; border-radius: 6px;')
            return
        gs = r.get("GroupInfo", [])
        if not gs:
            self.group_info_label.setText("暂无数据")
            return
        g = gs[0]
        info = "[" + str(g.get('GroupId', '')) + "] 名称: " + str(g.get('Name', '-')) + " | 群主: " + str(g.get('Owner_Account', '-')) + " | 成员数: " + str(g.get('MemberNum', 0)) + " | 创建时间: " + ts_format(g.get('CreateTime', 0))
        self.group_info_label.setText(info)
        self.group_info_label.setStyleSheet('color: ' + t['text'] + '; padding: 12px; background: ' + t['card'] + '; border-radius: 6px;')
        self.status_bar.showMessage("群组信息已加载: " + gid)
    def _get_members(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        gid = self.sidebar.get_input('group')
        if not gid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入群组ID")
            return
        self.status_bar.showMessage("正在加载群成员: " + gid + "...")
        self.btn_members.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.get_group_members(gid)
                self.members_loaded.emit(ok, r, gid)
            except Exception as e:
                self.members_loaded.emit(False, {'Error': str(e)}, gid)
        threading.Thread(target=worker, daemon=True).start()
    def _on_members_loaded_ui(self, ok, r, gid):
        self.btn_members.setEnabled(True)
        self.members_table.setRowCount(0)
        self._members_cache = []
        if not ok:
            self.status_bar.showMessage(r.get("ErrorInfo", "加载成员失败"))
            return
        members = r.get("MemberList", [])
        for m in members:
            acc = m.get("Member_Account", "")
            role = m.get("Role", "")
            jt = ts_format(m.get("JoinTime", 0))
            row = self.members_table.rowCount()
            self.members_table.insertRow(row)
            self.members_table.setItem(row, 0, QTableWidgetItem(acc))
            self.members_table.setItem(row, 1, QTableWidgetItem(role))
            self.members_table.setItem(row, 2, QTableWidgetItem(jt))
            self._members_cache.append({"account": acc, "role": role, "join_time": jt})
        self.status_bar.showMessage("已加载 " + str(len(members)) + " 位成员")
    def _on_member_double_click(self, index):
        row = index.row()
        if row >= 0:
            acc = self.members_table.item(row, 0).text()
            uid = self.sidebar.get_input('uid')
            if uid:
                self.load_chat_requested.emit(uid, acc)
            else:
                self.status_bar.showMessage("请先在侧边栏输入用户ID")
    def get_cached_members(self): return self._members_cache

class AccountPage(QWidget):
    account_checked = pyqtSignal(bool, dict, str)
    online_queried = pyqtSignal(bool, dict, str)
    profile_fetched = pyqtSignal(bool, dict, str)
    user_kicked = pyqtSignal(bool, dict, str)
    
    def __init__(self, client, sidebar, status_bar, parent=None):
        super().__init__(parent)
        self.client = client
        self.sidebar = sidebar
        self.status_bar = status_bar
        self._init_ui()
        self.account_checked.connect(self._on_account_checked_ui)
        self.online_queried.connect(self._on_online_queried_ui)
        self.profile_fetched.connect(self._on_profile_fetched_ui)
        self.user_kicked.connect(self._on_user_kicked_ui)
    def _init_ui(self):
        t = get_theme()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        header = QHBoxLayout()
        title = QLabel("账号工具")
        title.setStyleSheet('font-size: 18px; font-weight: bold;')
        header.addWidget(title)
        header.addStretch()
        layout.addLayout(header)
        cards_layout = QHBoxLayout()
        cards = [
            ("验证账号", "验证账号是否存在", "验证", self._check_account, t['accent']),
            ("在线状态", "查询在线/离线状态", "查询", self._query_online, t['green']),
            ("获取资料", "获取昵称/头像等", "获取", self._get_profile, t['purple']),
            ("强制下线", "强制用户从所有设备登出", "执行", self._kick_user, t['red']),
        ]
        for title_text, desc, btn_text, callback, color in cards:
            card = QFrame()
            card.setObjectName("card")
            card.setStyleSheet('QFrame#card { background: ' + t['card'] + '; border: 1px solid ' + t['border'] + '; border-radius: 8px; padding: 15px; }')
            card_layout = QVBoxLayout(card)
            card_layout.setSpacing(8)
            lbl_title = QLabel(title_text)
            lbl_title.setStyleSheet('font-size: 14px; font-weight: bold; color: ' + color + ';')
            card_layout.addWidget(lbl_title)
            lbl_desc = QLabel(desc)
            lbl_desc.setStyleSheet('color: ' + t['text_sub'] + '; font-size: 11px;')
            lbl_desc.setWordWrap(True)
            card_layout.addWidget(lbl_desc)
            card_layout.addStretch()
            btn = QPushButton(btn_text)
            btn.setStyleSheet('background: ' + color + ';')
            btn.clicked.connect(callback)
            card_layout.addWidget(btn)
            cards_layout.addWidget(card)
        layout.addLayout(cards_layout)
        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setPlaceholderText("执行日志将显示在此...")
        layout.addWidget(self.log_text)
    def _log(self, text):
        self.log_text.appendPlainText("[" + datetime.now().strftime("%H:%M:%S") + "] " + text)
    def _check_account(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        self.status_bar.showMessage("正在验证账号: " + uid + "...")
        def worker():
            try:
                ok, r = self.client.account_check([uid])
                self.account_checked.emit(ok, r, uid)
            except Exception as e:
                self.account_checked.emit(False, {"ErrorInfo": str(e)}, uid)
        threading.Thread(target=worker, daemon=True).start()
    def _query_online(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        self.status_bar.showMessage("正在查询在线状态: " + uid + "...")
        def worker():
            try:
                ok, r = self.client.query_online([uid])
                self.online_queried.emit(ok, r, uid)
            except Exception as e:
                self.online_queried.emit(False, {"ErrorInfo": str(e)}, uid)
        threading.Thread(target=worker, daemon=True).start()
    def _get_profile(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        self.status_bar.showMessage("正在获取资料: " + uid + "...")
        def worker():
            try:
                ok, r = self.client.get_profile([uid])
                self.profile_fetched.emit(ok, r, uid)
            except Exception as e:
                self.profile_fetched.emit(False, {"ErrorInfo": str(e)}, uid)
        threading.Thread(target=worker, daemon=True).start()
    def _kick_user(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        uid = self.sidebar.get_input('uid')
        if not uid:
            QMessageBox.warning(self, "提示", "请在侧边栏输入用户ID")
            return
        reply = QMessageBox.question(self, "确认", "确定要将 " + uid + " 强制下线吗?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.status_bar.showMessage("正在强制下线: " + uid + "...")
        def worker():
            try:
                ok, r = self.client.kick_user(uid)
                self.user_kicked.emit(ok, r, uid)
            except Exception as e:
                self.user_kicked.emit(False, {"ErrorInfo": str(e)}, uid)
        threading.Thread(target=worker, daemon=True).start()
    def _on_account_checked_ui(self, ok, r, uid):
        items = r.get("ResultItem", [])
        status = items[0].get("AccountStatus", "?") if items else r.get("ErrorInfo", "?")
        self._log("验证账号 [" + uid + "] -> " + status)
        self._log(json.dumps(r, ensure_ascii=False, indent=2))
        self.status_bar.showMessage("账号状态: " + status)
    def _on_online_queried_ui(self, ok, r, uid):
        qr = r.get("QueryResult", [])
        state = qr[0].get("State", "未知") if qr else r.get("ErrorInfo", "?")
        self._log("在线状态 [" + uid + "] -> " + state)
        self.status_bar.showMessage("在线状态: " + state)
    def _on_profile_fetched_ui(self, ok, r, uid):
        self._log("用户资料 [" + uid + "]")
        self._log(json.dumps(r, ensure_ascii=False, indent=2))
        self.status_bar.showMessage("资料已加载: " + uid)
    def _on_user_kicked_ui(self, ok, r, uid):
        self._log("强制下线 [" + uid + "]")
        self._log(json.dumps(r, ensure_ascii=False, indent=2))
        self.status_bar.showMessage("下线结果: " + r.get("ActionStatus", "完成"))

class BatchPage(QWidget):
    batch_checked = pyqtSignal(bool, dict, list)
    batch_online = pyqtSignal(bool, dict, list)
    batch_sent = pyqtSignal(int)
    msg_logged = pyqtSignal(str)
    
    def __init__(self, client, sidebar, status_bar, parent=None):
        super().__init__(parent)
        self.client = client
        self.sidebar = sidebar
        self.status_bar = status_bar
        self._results_cache = []
        self._init_ui()
        self.batch_checked.connect(self._on_batch_check_done)
        self.batch_online.connect(self._on_batch_online_done)
        self.batch_sent.connect(self._on_batch_send_done)
        self.msg_logged.connect(self._log_msg)
    def _init_ui(self):
        t = get_theme()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        header = QHBoxLayout()
        title = QLabel("批量操作")
        title.setStyleSheet('font-size: 18px; font-weight: bold;')
        header.addWidget(title)
        header.addStretch()
        layout.addLayout(header)
        tabs = QTabWidget()
        check_tab = QWidget()
        check_layout = QVBoxLayout(check_tab)
        check_layout.addWidget(QLabel("用户ID (每行一个或逗号分隔):"))
        self.batch_input = QPlainTextEdit()
        self.batch_input.setPlaceholderText("user1\nuser2\nuser3\n或: user1,user2,user3")
        self.batch_input.setMaximumHeight(120)
        check_layout.addWidget(self.batch_input)
        btn_row = QHBoxLayout()
        self.btn_import = QPushButton("从文件导入")
        self.btn_import.setObjectName("secondary")
        self.btn_import.clicked.connect(self._import_accounts)
        btn_row.addWidget(self.btn_import)
        self.btn_check_all = QPushButton("验证所有账号")
        self.btn_check_all.clicked.connect(self._batch_check)
        btn_row.addWidget(self.btn_check_all)
        self.btn_online_all = QPushButton("检查在线状态")
        self.btn_online_all.setObjectName("success")
        self.btn_online_all.clicked.connect(self._batch_online)
        btn_row.addWidget(self.btn_online_all)
        btn_row.addStretch()
        check_layout.addLayout(btn_row)
        self.batch_result = QTableWidget()
        self.batch_result.setColumnCount(4)
        self.batch_result.setHorizontalHeaderLabels(["账号", "状态", "在线", "详情"])
        self.batch_result.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.batch_result.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.batch_result.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.batch_result.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        check_layout.addWidget(self.batch_result)
        tabs.addTab(check_tab, "账号检查")
        msg_tab = QWidget()
        msg_layout = QVBoxLayout(msg_tab)
        msg_input_row = QHBoxLayout()
        msg_input_row.addWidget(QLabel("目标用户 (逗号分隔):"))
        self.msg_targets = QLineEdit()
        self.msg_targets.setPlaceholderText("user1,user2,user3")
        msg_input_row.addWidget(self.msg_targets, 1)
        msg_layout.addLayout(msg_input_row)
        msg_layout.addWidget(QLabel("消息内容:"))
        self.msg_content = QPlainTextEdit()
        self.msg_content.setPlaceholderText("输入要发送的消息...")
        self.msg_content.setMaximumHeight(100)
        msg_layout.addWidget(self.msg_content)
        btn_send_row = QHBoxLayout()
        self.btn_send_batch = QPushButton("发送给所有人")
        self.btn_send_batch.clicked.connect(self._batch_send)
        btn_send_row.addWidget(self.btn_send_batch)
        btn_send_row.addStretch()
        msg_layout.addLayout(btn_send_row)
        self.msg_log = QPlainTextEdit()
        self.msg_log.setReadOnly(True)
        self.msg_log.setPlaceholderText("发送日志将显示在此...")
        msg_layout.addWidget(self.msg_log)
        tabs.addTab(msg_tab, "批量发送")
        layout.addWidget(tabs)
    def _parse_accounts(self):
        text = self.batch_input.toPlainText().strip()
        if not text:
            return []
        if ',' in text:
            return [a.strip() for a in text.split(',') if a.strip()]
        return [a.strip() for a in text.split('\n') if a.strip()]
    def _import_accounts(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "导入账号", "", "文本文件 (*.txt);;所有文件 (*)")
        if file_path:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    accounts = [line.strip() for line in f if line.strip()]
                self.batch_input.setPlainText('\n'.join(accounts))
                self.status_bar.showMessage("已导入 " + str(len(accounts)) + " 个账号")
            except Exception as e:
                QMessageBox.warning(self, "错误", "导入失败: " + str(e))
    def _batch_check(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        accounts = self._parse_accounts()
        if not accounts:
            QMessageBox.warning(self, "提示", "请输入用户ID")
            return
        self.status_bar.showMessage("正在检查 " + str(len(accounts)) + " 个账号...")
        self.btn_check_all.setEnabled(False)
        self.batch_result.setRowCount(0)
        self._results_cache = []
        def worker():
            try:
                ok, r = self.client.account_check(accounts)
                self.batch_checked.emit(ok, r, accounts)
            except Exception as e:
                self.batch_checked.emit(False, {'Error': str(e)}, accounts)
        threading.Thread(target=worker, daemon=True).start()
    def _on_batch_check_done(self, ok, r, accounts):
        self.btn_check_all.setEnabled(True)
        if not ok:
            self.status_bar.showMessage(r.get("ErrorInfo", "失败"))
            return
        items = r.get("ResultItem", [])
        for item in items:
            acc = item.get("UserID", "")
            status = item.get("AccountStatus", "?")
            row = self.batch_result.rowCount()
            self.batch_result.insertRow(row)
            self.batch_result.setItem(row, 0, QTableWidgetItem(acc))
            self.batch_result.setItem(row, 1, QTableWidgetItem(status))
            self.batch_result.setItem(row, 2, QTableWidgetItem("-"))
            self.batch_result.setItem(row, 3, QTableWidgetItem(""))
            self._results_cache.append({"account": acc, "status": status, "online": "-", "details": ""})
        self.status_bar.showMessage("已检查 " + str(len(items)) + " 个账号")
    def _batch_online(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        accounts = self._parse_accounts()
        if not accounts:
            QMessageBox.warning(self, "提示", "请输入用户ID")
            return
        self.status_bar.showMessage("正在检查在线状态: " + str(len(accounts)) + " 个账号...")
        self.btn_online_all.setEnabled(False)
        def worker():
            try:
                ok, r = self.client.query_online(accounts)
                self.batch_online.emit(ok, r, accounts)
            except Exception as e:
                self.batch_online.emit(False, {'Error': str(e)}, accounts)
        threading.Thread(target=worker, daemon=True).start()
    def _on_batch_online_done(self, ok, r, accounts):
        self.btn_online_all.setEnabled(True)
        if not ok:
            self.status_bar.showMessage(r.get("ErrorInfo", "失败"))
            return
        results = r.get("QueryResult", [])
        for i, qr in enumerate(results):
            acc = qr.get("To_Account", "")
            state = qr.get("State", "?")
            if self.batch_result.rowCount() > i:
                self.batch_result.setItem(i, 2, QTableWidgetItem(state))
                if i < len(self._results_cache):
                    self._results_cache[i]["online"] = state
        self.status_bar.showMessage("已检查 " + str(len(results)) + " 个账号的在线状态")
    def _batch_send(self):
        if not self.client.is_connected():
            QMessageBox.warning(self, "提示", "请先点击顶栏【连接】")
            return
        targets = [t.strip() for t in self.msg_targets.text().split(',') if t.strip()]
        msg = self.msg_content.toPlainText().strip()
        if not targets or not msg:
            QMessageBox.warning(self, "提示", "请输入目标用户和消息")
            return
        self.status_bar.showMessage("正在发送消息至 " + str(len(targets)) + " 个用户...")
        self.btn_send_batch.setEnabled(False)
        def worker():
            for target in targets:
                try:
                    ok, r = self.client.send_msg(target, msg)
                    status = "成功" if r.get("ActionStatus") == "OK" else r.get("ErrorInfo", "失败")
                    self.msg_logged.emit("[" + datetime.now().strftime("%H:%M:%S") + "] " + target + " -> " + status)
                except Exception as e:
                    self.msg_logged.emit("[" + datetime.now().strftime("%H:%M:%S") + "] " + target + " -> 错误: " + str(e))
            self.batch_sent.emit(len(targets))
        threading.Thread(target=worker, daemon=True).start()
    def _log_msg(self, text):
        self.msg_log.appendPlainText(text)
    def _on_batch_send_done(self, count):
        self.btn_send_batch.setEnabled(True)
        self.status_bar.showMessage("已发送消息至 " + str(count) + " 个用户")
    def get_cached_results(self): return self._results_cache

class ExportPage(QWidget):
    def __init__(self, client, sidebar, status_bar, chat_page, contacts_page, groups_page, batch_page, parent=None):
        super().__init__(parent)
        self.client = client
        self.sidebar = sidebar
        self.status_bar = status_bar
        self.chat_page = chat_page
        self.contacts_page = contacts_page
        self.groups_page = groups_page
        self.batch_page = batch_page
        self._init_ui()
    def _init_ui(self):
        t = get_theme()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        header = QHBoxLayout()
        title = QLabel("数据导出")
        title.setStyleSheet('font-size: 18px; font-weight: bold;')
        header.addWidget(title)
        header.addStretch()
        layout.addLayout(header)
        cards_layout = QHBoxLayout()
        export_cards = [
            ("聊天记录", "导出聊天消息", self._export_chat, t['accent']),
            ("好友列表", "导出联系人", self._export_friends, t['green']),
            ("群组成员", "导出群组成员", self._export_members, t['purple']),
            ("批量结果", "导出批量检查结果", self._export_accounts, t['yellow']),
        ]
        for title_text, desc, callback, color in export_cards:
            card = QFrame()
            card.setObjectName("card")
            card_layout = QVBoxLayout(card)
            lbl_title = QLabel(title_text)
            lbl_title.setStyleSheet('font-size: 14px; font-weight: bold; color: ' + color + ';')
            card_layout.addWidget(lbl_title)
            lbl_desc = QLabel(desc)
            lbl_desc.setStyleSheet('color: ' + t['text_sub'] + '; font-size: 11px;')
            lbl_desc.setWordWrap(True)
            card_layout.addWidget(lbl_desc)
            card_layout.addStretch()
            btn_json = QPushButton("导出JSON")
            btn_json.clicked.connect(lambda checked, cb=callback, fmt='json': cb(fmt))
            card_layout.addWidget(btn_json)
            btn_xlsx = QPushButton("导出Excel")
            btn_xlsx.setObjectName("success")
            btn_xlsx.clicked.connect(lambda checked, cb=callback, fmt='xlsx': cb(fmt))
            card_layout.addWidget(btn_xlsx)
            cards_layout.addWidget(card)
        layout.addLayout(cards_layout)
        self.export_log = QPlainTextEdit()
        self.export_log.setReadOnly(True)
        self.export_log.setPlaceholderText("导出日志将显示在此...")
        layout.addWidget(self.export_log)
    def _log(self, text):
        self.export_log.appendPlainText("[" + datetime.now().strftime("%H:%M:%S") + "] " + text)
    def _export_chat(self, fmt='json'):
        msgs = self.chat_page.get_cached_messages()
        if not msgs:
            QMessageBox.warning(self, "提示", "未加载聊天记录，请先加载聊天记录")
            return
        if fmt == 'json':
            file_path, _ = QFileDialog.getSaveFileName(self, "保存JSON", "chat_history.json", "JSON文件 (*.json)")
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(msgs, f, ensure_ascii=False, indent=2)
                self._log("已导出 " + str(len(msgs)) + " 条消息至 " + file_path)
        else:
            if not HAS_XLSX:
                QMessageBox.warning(self, "提示", "未安装openpyxl，请运行: pip install openpyxl")
                return
            file_path, _ = QFileDialog.getSaveFileName(self, "保存Excel", "chat_history.xlsx", "Excel文件 (*.xlsx)")
            if file_path:
                wb = openpyxl.Workbook()
                ws = wb.active
                ws.title = "聊天记录"
                ws.append(["发送者", "接收者", "时间", "类型", "内容"])
                for msg in msgs:
                    sender = msg.get("From_Account", "")
                    stamp = msg.get("MsgTimestamp", 0)
                    body = msg.get("MsgBody", [])
                    for b in body:
                        mt = b.get("MsgType", "")
                        mc = b.get("MsgContent", {})
                        content = mc.get("Text", str(mc)) if mt == "TIMTextElem" else "[" + mt + "]"
                        ws.append([sender, "", ts_format(stamp), mt, content])
                wb.save(file_path)
                self._log("已导出 " + str(len(msgs)) + " 条消息至 " + file_path)
    def _export_friends(self, fmt='json'):
        friends = self.contacts_page.get_cached_friends()
        if not friends:
            QMessageBox.warning(self, "提示", "未加载好友列表，请先加载好友")
            return
        if fmt == 'json':
            file_path, _ = QFileDialog.getSaveFileName(self, "保存JSON", "friends.json", "JSON文件 (*.json)")
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(friends, f, ensure_ascii=False, indent=2)
                self._log("已导出 " + str(len(friends)) + " 位好友至 " + file_path)
        else:
            if not HAS_XLSX:
                QMessageBox.warning(self, "提示", "未安装openpyxl，请运行: pip install openpyxl")
                return
            file_path, _ = QFileDialog.getSaveFileName(self, "保存Excel", "friends.xlsx", "Excel文件 (*.xlsx)")
            if file_path:
                wb = openpyxl.Workbook()
                ws = wb.active
                ws.title = "好友"
                ws.append(["账号", "备注", "添加时间", "来源"])
                for f in friends:
                    ws.append([f.get("account", ""), f.get("remark", ""), f.get("add_time", ""), f.get("source", "")])
                wb.save(file_path)
                self._log("已导出 " + str(len(friends)) + " 位好友至 " + file_path)
    def _export_members(self, fmt='json'):
        members = self.groups_page.get_cached_members()
        if not members:
            QMessageBox.warning(self, "提示", "未加载群成员，请先加载成员")
            return
        if fmt == 'json':
            file_path, _ = QFileDialog.getSaveFileName(self, "保存JSON", "group_members.json", "JSON文件 (*.json)")
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(members, f, ensure_ascii=False, indent=2)
                self._log("已导出 " + str(len(members)) + " 位成员至 " + file_path)
        else:
            if not HAS_XLSX:
                QMessageBox.warning(self, "提示", "未安装openpyxl，请运行: pip install openpyxl")
                return
            file_path, _ = QFileDialog.getSaveFileName(self, "保存Excel", "group_members.xlsx", "Excel文件 (*.xlsx)")
            if file_path:
                wb = openpyxl.Workbook()
                ws = wb.active
                ws.title = "成员"
                ws.append(["账号", "角色", "加入时间"])
                for m in members:
                    ws.append([m.get("account", ""), m.get("role", ""), m.get("join_time", "")])
                wb.save(file_path)
                self._log("已导出 " + str(len(members)) + " 位成员至 " + file_path)
    def _export_accounts(self, fmt='json'):
        results = self.batch_page.get_cached_results()
        if not results:
            QMessageBox.warning(self, "提示", "无批量结果，请先运行批量检查")
            return
        if fmt == 'json':
            file_path, _ = QFileDialog.getSaveFileName(self, "保存JSON", "batch_results.json", "JSON文件 (*.json)")
            if file_path:
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(results, f, ensure_ascii=False, indent=2)
                self._log("已导出 " + str(len(results)) + " 条结果至 " + file_path)
        else:
            if not HAS_XLSX:
                QMessageBox.warning(self, "提示", "未安装openpyxl，请运行: pip install openpyxl")
                return
            file_path, _ = QFileDialog.getSaveFileName(self, "保存Excel", "batch_results.xlsx", "Excel文件 (*.xlsx)")
            if file_path:
                wb = openpyxl.Workbook()
                ws = wb.active
                ws.title = "结果"
                ws.append(["账号", "状态", "在线", "详情"])
                for r in results:
                    ws.append([r.get("account", ""), r.get("status", ""), r.get("online", ""), r.get("details", "")])
                wb.save(file_path)
                self._log("已导出 " + str(len(results)) + " 条结果至 " + file_path)

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.client = IMClient()
        self._connected = False
        self.setWindowTitle("IM Probe v2.0 - Tencent Cloud IM Security Tool")
        self.setMinimumSize(1400, 900)
        self._set_window_icon()
        self._init_ui()
        self._apply_theme()
    def _set_window_icon(self):
        try:
            icon_path = resource_path("1.ico")
            if os.path.exists(icon_path):
                self.setWindowIcon(QIcon(icon_path))
                return
        except:
            pass
        try:
            from PIL import Image, ImageDraw, ImageFont
            import io
            size = 64
            img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
            draw = ImageDraw.Draw(img)
            draw.ellipse([4, 4, size-4, size-4], fill=(33, 38, 45, 255))
            draw.ellipse([8, 8, size-8, size-8], fill=(13, 17, 23, 255))
            try:
                font = ImageFont.truetype("arial.ttf", 28)
            except:
                font = ImageFont.load_default()
            text = "IM"
            bbox = draw.textbbox((0, 0), text, font=font)
            x = (size - (bbox[2] - bbox[0])) // 2
            y = (size - (bbox[3] - bbox[1])) // 2 - 3
            draw.text((x, y), text, font=font, fill=(88, 166, 255, 255))
            buffer = io.BytesIO()
            img.save(buffer, format='PNG')
            buffer.seek(0)
            pixmap = QPixmap()
            pixmap.loadFromData(buffer.read())
            self.setWindowIcon(QIcon(pixmap))
        except:
            pass
    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.topbar = TopBar()
        self.topbar.connect_clicked.connect(self._connect)
        self.topbar.theme_toggled.connect(self._toggle_theme)
        layout.addWidget(self.topbar)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        self.sidebar = SideNav()
        self.sidebar.nav_changed.connect(self._switch_page)
        body.addWidget(self.sidebar)
        self.stack = QStackedWidget()
        self.chat_page = ChatPage(self.client, self.sidebar, self.statusBar())
        self.contacts_page = ContactsPage(self.client, self.sidebar, self.statusBar())
        self.contacts_page.load_chat_requested.connect(self._on_load_chat_requested)
        self.groups_page = GroupsPage(self.client, self.sidebar, self.statusBar())
        self.groups_page.load_chat_requested.connect(self._on_load_chat_requested)
        self.account_page = AccountPage(self.client, self.sidebar, self.statusBar())
        self.batch_page = BatchPage(self.client, self.sidebar, self.statusBar())
        self.stack.addWidget(self.chat_page)
        self.stack.addWidget(self.contacts_page)
        self.stack.addWidget(self.groups_page)
        self.stack.addWidget(self.account_page)
        self.stack.addWidget(self.batch_page)
        self.export_page = None
        body.addWidget(self.stack)
        layout.addLayout(body)
        self.statusBar().showMessage("就绪 - 点击连接开始")
        self.sidebar.highlight("chat")
    def _apply_theme(self):
        self.setStyleSheet(get_stylesheet())
    def _toggle_theme(self):
        toggle_theme()
        self._apply_theme()
    def _switch_page(self, key):
        page_map = {'chat': 0, 'contacts': 1, 'groups': 2, 'account': 3, 'batch': 4, 'export': 5}
        if key == 'export' and self.export_page is None:
            self.export_page = ExportPage(self.client, self.sidebar, self.statusBar(), self.chat_page, self.contacts_page, self.groups_page, self.batch_page)
            self.stack.addWidget(self.export_page)
        self.stack.setCurrentIndex(page_map.get(key, 0))
        self.sidebar.highlight(key)
    def _on_load_chat_requested(self, uid, peer):
        self.stack.setCurrentIndex(0)
        self.sidebar.highlight('chat')
        self.chat_page.load_history_for(uid, peer)
    def _connect(self, appid, key, admin):
        if not appid or not key:
            QMessageBox.warning(self, "提示", "请输入AppID和SecretKey")
            return
        try:
            ts, exp = self.client.connect(appid, key, admin)
            self._connected = True
            self.topbar.set_connected(True)
            self.statusBar().showMessage("已连接 | 管理员: " + admin + " | 有效期 " + str(exp // 86400) + " 天")
        except Exception as e:
            self.topbar.set_connected(False)
            QMessageBox.critical(self, "连接失败", str(e))

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
