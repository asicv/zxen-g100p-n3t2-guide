#!/usr/bin/env python3
"""ZTE FWPM port-forward manager over Telnet.

The program only operates on the FWPM table. It does not change firmware,
Telnet accounts, or WAN settings. Always keep a backup of the ONT configuration.
"""
import html
import os
import re
import select
import socket
import subprocess
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

PROMPT = re.compile(rb"(?:^|[\r\n])[^\r\n]{0,64}#\s*$")
LOGIN_PROMPT = re.compile(rb"login:\s*$", re.I)
PASS_PROMPT = re.compile(rb"password:\s*$", re.I)
LOGIN_FAIL = re.compile(rb"(?:access\s+denied|login\s+incorrect|authentication\s+failed)", re.I)
ANSI_RE = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]")
SAFE = re.compile(r"^[A-Za-z0-9_.:-]+$")
IP = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
PORT = re.compile(r"^\d{1,5}$")

# Protocol IDs verified from /home/httpd/app_virtual_conf_t.gch on ZXEN G100P-N3T2
PROTO_LABELS = {
    "0": "TCP",
    "1": "UDP",
    "2": "TCP AND UDP",
}

IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240
OPT_ECHO = 1
OPT_SGA = 3


def telnet_process(data: bytes):
    """Strip Telnet IAC commands and generate RFC 854 replies.

    Returns (cleaned_bytes, reply_bytes, remainder_bytes).
    """
    out = bytearray()
    reply = bytearray()
    n = len(data)
    i = 0
    while i < n:
        b = data[i]
        if b != IAC:
            out.append(b)
            i += 1
            continue
        if i + 1 >= n:
            return bytes(out), bytes(reply), data[i:]
        cmd = data[i + 1]
        if cmd == IAC:
            out.append(IAC)
            i += 2
            continue
        if cmd in (DO, DONT, WILL, WONT):
            if i + 2 >= n:
                return bytes(out), bytes(reply), data[i:]
            opt = data[i + 2]
            if cmd == DO:
                reply.extend((IAC, WONT, opt))
            elif cmd == WILL:
                if opt in (OPT_ECHO, OPT_SGA):
                    reply.extend((IAC, DO, opt))
                else:
                    reply.extend((IAC, DONT, opt))
            i += 3
            continue
        if cmd == SB:
            j = i + 2
            while j + 1 < n and not (data[j] == IAC and data[j + 1] == SE):
                j += 1
            if j + 1 >= n:
                return bytes(out), bytes(reply), data[i:]
            i = j + 2
            continue
        i += 2
    return bytes(out), bytes(reply), b""


class Telnet:
    def __init__(self, host, port, user, password, timeout=10):
        self.host, self.port, self.user, self.password = host, int(port), user, password
        self.timeout = timeout
        self.sock = None
        self._iac_rem = b""

    def _read_until(self, patterns, timeout=None, label=""):
        if not isinstance(patterns, (list, tuple)):
            patterns = [patterns]
        timeout = timeout or self.timeout
        end = time.time() + timeout
        buf = bytearray()
        while time.time() < end:
            wait = max(0.05, min(0.5, end - time.time()))
            r, _, _ = select.select([self.sock], [], [], wait)
            if not r:
                continue
            chunk = self.sock.recv(4096)
            if not chunk:
                tail = buf.decode("utf-8", "replace").strip()[-200:]
                raise ConnectionError(f"光猫已关闭 Telnet 连接。已收到：{tail or '(无输出)'}")
            cleaned, reply, self._iac_rem = telnet_process(self._iac_rem + chunk)
            if reply:
                try:
                    self.sock.sendall(reply)
                except OSError:
                    pass
            if cleaned:
                buf.extend(ANSI_RE.sub(b"", cleaned))
            data = bytes(buf)
            for pat in patterns:
                if pat.search(data) if hasattr(pat, "search") else pat in data:
                    return data
        tail = buf.decode("utf-8", "replace").strip()[-200:]
        raise TimeoutError(f"等待光猫 Telnet 响应超时（{label or 'prompt'}）。已收到：{tail or '(无输出)'}")

    def _sendline(self, text):
        self.sock.sendall(text.encode("ascii") + b"\r\n")

    def _drain(self):
        if not self.sock:
            return
        while True:
            r, _, _ = select.select([self.sock], [], [], 0.05)
            if not r:
                break
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            _, reply, self._iac_rem = telnet_process(self._iac_rem + chunk)
            if reply:
                try:
                    self.sock.sendall(reply)
                except OSError:
                    break

    def connect(self):
        self.close()
        try:
            self.sock = socket.create_connection((self.host, self.port), self.timeout)
            self._read_until(LOGIN_PROMPT, label="Login:")
            self._sendline(self.user)
            self._read_until(PASS_PROMPT, label="Password:")
            self._sendline(self.password)
            reply = self._read_until([PROMPT, LOGIN_FAIL, LOGIN_PROMPT], label="Shell 提示符")
            if LOGIN_FAIL.search(reply) or (LOGIN_PROMPT.search(reply) and not PROMPT.search(reply)):
                raise RuntimeError("Telnet 登录被拒绝：用户名或密码错误")
        except Exception:
            self.close()
            raise

    def command(self, command, timeout=None):
        if not self.sock:
            self.connect()
        try:
            self._drain()
            self._sendline(command)
            out = self._read_until(PROMPT, timeout=timeout or self.timeout, label=command)
            return out.decode("utf-8", "replace")
        except Exception:
            self.close()
            raise

    def close(self):
        self._iac_rem = b""
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


def parse_fwpm(text):
    rows = []
    for row_no, body in re.findall(r'<Row\s+No="(\d+)">(.*?)</Row>', text, re.S):
        vals = {n: html.unescape(v) for n, v in re.findall(r'<DM\s+name="([^"]+)"\s+val="([^"]*)"', body)}
        vals["_row"] = int(row_no)
        rows.append(vals)
    return sorted(rows, key=lambda x: x["_row"])


class App(tk.Tk):
    FIELDS = [
        ("WANCViewName", "WAN连接视图", "IGD.WD1.WCD3.WCPPP1"),
        ("WANCName", "WAN连接名", "3_Internet_R_"),
        ("Name", "规则名称", "pm_1"),
        ("Protocol", "协议（0=TCP, 1=UDP, 2=TCP+UDP）", "0"),
        ("MinRemoteHost", "远端IP起始", "0.0.0.0"),
        ("MaxRemoteHost", "远端IP结束", "0.0.0.0"),
        ("MinExtPort", "外部端口起始", "5001"),
        ("MaxExtPort", "外部端口结束", "5001"),
        ("InternalHost", "内网主机IP", "192.168.1.100"),
        ("MinIntPort", "内部端口起始", "5001"),
        ("MaxIntPort", "内部端口结束", "5001"),
    ]

    def __init__(self):
        super().__init__()
        self.title("ZTE FWPM 端口转发管理器")
        self.geometry("980x580")
        self.telnet = None
        self.telnet_cfg = None
        self.io_lock = threading.Lock()
        self.rows = []
        self._build()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self):
        if self.telnet:
            self.telnet.close()
        self.destroy()

    def _build(self):
        top = ttk.LabelFrame(self, text="Telnet 连接（已固化可直接填写固化账密）")
        top.pack(fill="x", padx=8, pady=8)
        labels = [("地址", "host", "192.168.1.1"), ("端口", "port", "23"), ("用户名", "user", ""), ("密码", "password", "")]
        self.conn = {}
        for i, (lab, key, val) in enumerate(labels):
            ttk.Label(top, text=lab).grid(row=0, column=i * 2, padx=(6, 2), pady=6)
            e = ttk.Entry(top, width=18, show="*" if key == "password" else "")
            e.insert(0, val)
            e.grid(row=0, column=i * 2 + 1, padx=(0, 8), pady=6)
            self.conn[key] = e
        ttk.Button(top, text="打开 ZteTelnet", command=self.launch_helper).grid(row=0, column=8, padx=(0, 6))
        ttk.Button(top, text="读取 FWPM", command=self.refresh).grid(row=0, column=9, padx=8)
        self.status = tk.StringVar(value="填写光猫 Telnet 地址、用户名和密码后点击「读取 FWPM」。")
        ttk.Label(self, textvariable=self.status, foreground="#444").pack(fill="x", padx=10)

        cols = ("row", "name", "proto", "ext", "host", "int")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=14)
        heads = {"row": "行号", "name": "名称", "proto": "协议", "ext": "外部端口", "host": "内网主机", "int": "内部端口"}
        for c in cols:
            self.tree.heading(c, text=heads[c])
            self.tree.column(c, width=140 if c != "row" else 60)
        self.tree.pack(fill="both", expand=True, padx=8, pady=6)
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8, pady=8)
        ttk.Button(bar, text="新增", command=self.add).pack(side="left", padx=4)
        ttk.Button(bar, text="修改选中", command=self.edit).pack(side="left", padx=4)
        ttk.Button(bar, text="删除选中", command=self.delete).pack(side="left", padx=4)
        ttk.Button(bar, text="保存 DB", command=self.save).pack(side="left", padx=4)
        ttk.Label(bar, text="修改后先读取确认，再点击保存 DB。").pack(side="right")

    def launch_helper(self):
        candidates = []
        configured = os.environ.get("ZTE_TELNET_EXE", "").strip()
        if configured:
            candidates.append(configured)
        candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ZteTelnet.exe"))
        path = next((p for p in candidates if os.path.isfile(p)), None)
        if not path:
            path = filedialog.askopenfilename(
                title="选择 ZteTelnet.exe",
                filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")],
            )
            if not path:
                return
        try:
            subprocess.Popen([path], cwd=os.path.dirname(path))
            self.status.set("已打开外部工具：如尚未固化请先开启临时 Telnet，再填入账密。")
        except OSError as e:
            messagebox.showerror("启动失败", str(e))

    def _get_conn_cfg(self):
        vals = {k: e.get().strip() for k, e in self.conn.items()}
        if not vals["host"]:
            raise ValueError("请填写光猫地址")
        if not PORT.match(vals["port"]) or not (1 <= int(vals["port"]) <= 65535):
            raise ValueError("端口必须是 1-65535 的数字")
        if not vals["user"] or not vals["password"]:
            raise ValueError("请填写 Telnet 用户名和密码")
        return (vals["host"], int(vals["port"]), vals["user"], vals["password"])

    def _run_with_cfg(self, cfg, cmd):
        with self.io_lock:
            if self.telnet is None or self.telnet_cfg != cfg:
                if self.telnet is not None:
                    self.telnet.close()
                self.telnet = Telnet(*cfg)
                self.telnet_cfg = cfg
            try:
                return self.telnet.command(cmd)
            except Exception:
                if self.telnet is not None:
                    self.telnet.close()
                    self.telnet = None
                raise

    def _fail(self, title, msg):
        self.status.set(f"{title}：{msg}")
        messagebox.showerror(title, msg)

    def _check_cmd_output(self, out):
        low = out.lower()
        if "access denied" in low:
            raise RuntimeError("当前 Telnet 账号权限不足（Access Denied），无法执行 sendcmd。")
        if "not find" in low:
            raise RuntimeError("光猫未找到 FWPM 数据表。")

    def refresh(self):
        try:
            cfg = self._get_conn_cfg()
        except ValueError as e:
            self._fail("参数错误", str(e))
            return
        self.status.set(f"正在连接 {cfg[0]}:{cfg[1]} 并读取 FWPM...")

        def work():
            try:
                out = self._run_with_cfg(cfg, "sendcmd 1 DB p FWPM")
                self._check_cmd_output(out)
                rows = parse_fwpm(out)
                self.after(0, lambda r=rows: self.show_rows(r))
            except Exception as e:
                msg = str(e)
                self.after(0, lambda m=msg: self._fail("读取失败", m))

        threading.Thread(target=work, daemon=True).start()

    def show_rows(self, rows):
        self.rows = rows
        for item in self.tree.get_children():
            self.tree.delete(item)
        for r in rows:
            proto = PROTO_LABELS.get(r.get("Protocol", ""), r.get("Protocol", ""))
            self.tree.insert(
                "",
                "end",
                iid=str(r["_row"]),
                values=(
                    r["_row"],
                    r.get("Name", ""),
                    proto,
                    r.get("MinExtPort", ""),
                    r.get("InternalHost", ""),
                    r.get("MinIntPort", ""),
                ),
            )
        self.status.set(f"已读取 {len(rows)} 条 FWPM 规则。")

    def selected(self):
        sel = self.tree.selection()
        if not sel:
            raise ValueError("请先选择一条规则")
        row = int(sel[0])
        return next(r for r in self.rows if r["_row"] == row)

    def dialog(self, initial=None):
        initial = initial or {}
        win = tk.Toplevel(self)
        win.title("端口转发规则")
        win.transient(self)
        win.grab_set()
        entries = {}
        for i, (key, label, default) in enumerate(self.FIELDS):
            ttk.Label(win, text=label).grid(row=i, column=0, sticky="w", padx=8, pady=4)
            e = ttk.Entry(win, width=42)
            e.insert(0, initial.get(key, default))
            e.grid(row=i, column=1, padx=8, pady=4)
            entries[key] = e
        enabled = tk.IntVar(value=int(initial.get("Enable", "1") or 1))
        ttk.Checkbutton(win, text="启用", variable=enabled).grid(row=len(self.FIELDS), column=1, sticky="w", padx=8, pady=4)
        result = []

        def ok():
            vals = {k: e.get().strip() for k, e in entries.items()}
            vals["Enable"] = str(enabled.get())
            try:
                self.validate(vals)
            except ValueError as e:
                messagebox.showerror("参数错误", str(e), parent=win)
                return
            result.append(vals)
            win.destroy()

        ttk.Button(win, text="确定", command=ok).grid(row=len(self.FIELDS) + 1, column=1, sticky="e", padx=8, pady=8)
        win.wait_window()
        return result[0] if result else None

    @staticmethod
    def validate(v):
        for k in ("WANCViewName", "WANCName", "Name", "Protocol"):
            if not SAFE.match(v[k]):
                raise ValueError(k + " 含有不允许的字符")
        for k in ("MinRemoteHost", "MaxRemoteHost", "InternalHost"):
            if not IP.match(v[k]):
                raise ValueError(k + " 不是有效 IPv4 地址")
        for k in ("MinExtPort", "MaxExtPort", "MinIntPort", "MaxIntPort"):
            if not PORT.match(v[k]) or not (1 <= int(v[k]) <= 65535):
                raise ValueError(k + " 端口范围必须是 1-65535")
        if v["Protocol"] not in PROTO_LABELS:
            raise ValueError("Protocol 只能填 0 (TCP)、1 (UDP) 或 2 (TCP+UDP)")

    def _set_rule(self, cfg, row, v):
        view = v["WANCViewName"] + ".FWPM" + str(row + 1)
        vals = {"ViewName": view, **v}
        for key, val in vals.items():
            self._run_with_cfg(cfg, f"sendcmd 1 DB set FWPM {row} {key} {val}")

    def add(self):
        try:
            cfg = self._get_conn_cfg()
        except ValueError as e:
            self._fail("参数错误", str(e))
            return
        v = self.dialog()
        if not v:
            return
        self.status.set("正在新增 FWPM 规则...")

        def work():
            try:
                self._run_with_cfg(cfg, "sendcmd 1 DB addr FWPM")
                out = self._run_with_cfg(cfg, "sendcmd 1 DB p FWPM")
                self._check_cmd_output(out)
                rows = parse_fwpm(out)
                row = max(r["_row"] for r in rows)
                self._set_rule(cfg, row, v)
                self._run_with_cfg(cfg, "sendcmd 1 DB save")
                self.after(0, self.refresh)
            except Exception as e:
                msg = str(e)
                self.after(0, lambda m=msg: self._fail("新增失败", m))

        threading.Thread(target=work, daemon=True).start()

    def edit(self):
        try:
            cfg = self._get_conn_cfg()
            old = self.selected()
        except Exception as e:
            messagebox.showerror("提示", str(e))
            return
        v = self.dialog(old)
        if not v:
            return
        self.status.set(f"正在修改第 {old['_row']} 条 FWPM 规则...")

        def work():
            try:
                self._set_rule(cfg, old["_row"], v)
                self._run_with_cfg(cfg, "sendcmd 1 DB save")
                self.after(0, self.refresh)
            except Exception as e:
                msg = str(e)
                self.after(0, lambda m=msg: self._fail("修改失败", m))

        threading.Thread(target=work, daemon=True).start()

    def delete(self):
        try:
            cfg = self._get_conn_cfg()
            old = self.selected()
        except Exception as e:
            messagebox.showerror("提示", str(e))
            return
        if not messagebox.askyesno("确认删除", "删除选中的 FWPM 规则？"):
            return
        self.status.set(f"正在删除第 {old['_row']} 条 FWPM 规则...")

        def work():
            try:
                self._run_with_cfg(cfg, f"sendcmd 1 DB delr FWPM {old['_row']}")
                self._run_with_cfg(cfg, "sendcmd 1 DB save")
                self.after(0, self.refresh)
            except Exception as e:
                msg = str(e)
                self.after(0, lambda m=msg: self._fail("删除失败", m))

        threading.Thread(target=work, daemon=True).start()

    def save(self):
        try:
            cfg = self._get_conn_cfg()
        except ValueError as e:
            self._fail("参数错误", str(e))
            return
        self.status.set("正在保存 DB...")

        def work():
            try:
                self._run_with_cfg(cfg, "sendcmd 1 DB save")
                self.after(0, lambda: self.status.set("已执行 DB save。"))
            except Exception as e:
                msg = str(e)
                self.after(0, lambda m=msg: self._fail("保存失败", m))

        threading.Thread(target=work, daemon=True).start()


if __name__ == "__main__":
    App().mainloop()
