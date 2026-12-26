from __future__ import annotations

# 在线采集（可选功能）：SSH 只读命令白名单，替代人工敲命令导出配置。
# 安全约束：仅允许 display/show 只读命令；不保存密码；调用方负责日志留痕。

READONLY_COMMANDS = {
    "huawei": ["display current-configuration", "display interface brief", "display bgp peer", "display ospf peer brief"],
    "h3c": ["display current-configuration", "display interface brief", "display bgp peer", "display ospf peer"],
    "cisco": ["show running-config", "show ip interface brief", "show ip bgp summary", "show ip ospf neighbor"],
}

def _check_readonly(cmd: str) -> None:
    low = cmd.strip().lower()
    if not (low.startswith("display ") or low.startswith("show ")):
        raise ValueError(f"非只读命令被拒绝: {cmd}")

def collect_via_ssh(host: str, username: str, password: str, vendor: str = "huawei", port: int = 22, timeout: int = 15) -> str:
    """SSH 登录设备执行只读命令，返回拼接文本。需要 paramiko（可选依赖）。"""
    try:
        import paramiko
    except ImportError as exc:
        raise RuntimeError("缺少 paramiko，请安装: pip install paramiko") from exc
    cmds = READONLY_COMMANDS.get(vendor, READONLY_COMMANDS["huawei"])
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port=port, username=username, password=password, timeout=timeout, look_for_keys=False, allow_agent=False)
    try:
        parts = []
        for cmd in cmds:
            _check_readonly(cmd)
            _stdin, stdout, _stderr = client.exec_command(cmd, timeout=timeout)
            parts.append(stdout.read().decode("utf-8", errors="replace"))
        return "\n".join(parts)
    finally:
        client.close()
