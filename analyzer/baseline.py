from __future__ import annotations

import re

# 工控网安全基线检查（v1.2）
# 结果三档：pass 通过 / fail 不通过 / unknown 未检测到（文本中未看到，可能未配置或不在本份文本中）

REMEDIATION = {
    "Telnet 关闭": "⚠ 防锁死顺序：①先开 SSH 并新开窗口验证能登录 ②备份配置 ③再关 Telnet。华为: undo telnet server enable；思科: transport input ssh。回滚: 华为 telnet server enable / 思科 transport input telnet。",
    "SSH 版本": "建议升级 SSHv2。华为: ssh server version 2；思科: ip ssh version 2。",
    "SSH 源地址限制": "⚠ 先把自己当前 IP 加入放行名单再启用 ACL，否则会把自己锁在外面。华为: ssh server acl <acl>；思科: access-class <acl> in。回滚: undo ssh server acl / no access-class。",
    "SNMP 版本": "建议升级 SNMPv3 并删除默认 community。华为: undo snmp-agent community public；思科: no snmp-server community public。",
    "Syslog 日志服务器": "建议配置日志服务器。华为: info-center loghost <IP>；思科: logging host <IP>。",
    "操作审计": "建议开启命令审计/AAA accounting，记录谁在何时改了什么。",
    "密码复杂度策略": "建议开启密码复杂度：长度、大小写、数字、特殊字符。",
    "密码过期策略": "建议设置密码有效期，如 90 天。",
    "登录失败锁定": "建议设置失败锁定，如 5 次失败锁定 10 分钟。",
    "登录超时退出": "建议 idle-timeout 5~10 分钟，避免会话长期挂着。",
    "三权分立账户": "建议分设管理员/审计员/操作员账户，权限分离。",
    "默认弱口令账户": "建议删除默认账户或改强口令。",
    "NTP 时间同步": "建议配置 NTP，保证日志时间准确。",
    "登录提示 Banner": "建议配置登录提示：未经授权禁止访问，操作将被记录。",
}

def _item(name, status, detail):
    return {"name": name, "status": status, "detail": detail, "remediation": REMEDIATION.get(name, "") if status != "pass" else ""}

def check_baseline(text: str, vendor: str = "unknown") -> list[dict]:
    lower = text.lower()
    items: list[dict] = []

    # Telnet 关闭、只开 SSH
    telnet_on = bool(re.search(r"protocol inbound (all|telnet)|transport input (all|telnet)|(?<!s)telnet server enable", lower))
    ssh_on = bool(re.search(r"protocol inbound ssh|transport input ssh|s(?<!s)telnet server enable|ssh server enable", lower))
    if telnet_on:
        items.append(_item("Telnet 关闭", "fail", "检测到 Telnet 允许登录，应关闭 Telnet、只开 SSH"))
    elif ssh_on:
        items.append(_item("Telnet 关闭", "pass", "仅检测到 SSH 登录，未见 Telnet"))
    else:
        items.append(_item("Telnet 关闭", "unknown", "未检测到远程登录协议配置"))

    # SSH 版本
    if re.search(r"ssh (server )?version 2|s(?<!s)telnet server enable", lower):
        items.append(_item("SSH 版本", "pass", "SSHv2"))
    elif re.search(r"ssh (server )?version 1", lower):
        items.append(_item("SSH 版本", "fail", "SSHv1 安全性低，应升级到 SSHv2"))
    elif ssh_on:
        items.append(_item("SSH 版本", "unknown", "已开 SSH，但未检测到版本声明"))
    else:
        items.append(_item("SSH 版本", "unknown", "未检测到 SSH 配置"))

    # SSH 源 IP 限制（ACL）
    if re.search(r"(ssh|stelnet) server acl|access-class .* in", lower):
        items.append(_item("SSH 源地址限制", "pass", "已配置 ACL 限制登录源"))
    else:
        items.append(_item("SSH 源地址限制", "unknown", "未检测到 SSH 登录 ACL"))

    # SNMP 版本
    if re.search(r"snmp-agent (group|usm-user).*v3|snmp-server (group|user).*v3", lower):
        items.append(_item("SNMP 版本", "pass", "SNMPv3"))
    elif re.search(r"snmp-agent community|snmp-server community", lower):
        weak = bool(re.search(r"community (public|private)\b", lower))
        items.append(_item("SNMP 版本", "fail", "SNMPv1/v2c" + ("，且 community 为默认 public/private" if weak else "，安全性低，建议升级 v3")))
    else:
        items.append(_item("SNMP 版本", "unknown", "未检测到 SNMP 配置"))

    # Syslog
    if re.search(r"info-center loghost|logging host|logging \d+\.\d+\.\d+\.\d+", lower):
        items.append(_item("Syslog 日志服务器", "pass", "已配置日志服务器"))
    else:
        items.append(_item("Syslog 日志服务器", "unknown", "未检测到 syslog 服务器配置"))

    # 命令审计
    if re.search(r"command-privilege|aaa .*accounting|accounting.*command|info-center.*command", lower):
        items.append(_item("操作审计", "pass", "检测到命令/AAA 审计配置"))
    else:
        items.append(_item("操作审计", "unknown", "未检测到操作审计配置"))

    # 密码复杂度
    if re.search(r"password-control|password complexity|password-policy|aaa password", lower):
        items.append(_item("密码复杂度策略", "pass", "已配置密码策略"))
    else:
        items.append(_item("密码复杂度策略", "unknown", "未检测到密码复杂度策略"))

    # 密码过期
    if re.search(r"password-control aging|password expire|password-policy.*expire", lower):
        items.append(_item("密码过期策略", "pass", "已配置密码过期"))
    else:
        items.append(_item("密码过期策略", "unknown", "未检测到密码过期策略"))

    # 登录失败锁定
    if re.search(r"lockout|login-fail|authentication.*lock|password-control lockout", lower):
        items.append(_item("登录失败锁定", "pass", "已配置失败锁定"))
    else:
        items.append(_item("登录失败锁定", "unknown", "未检测到登录失败锁定配置"))

    # 超时退出
    m = re.search(r"idle-timeout\s+(\d+)", lower) or re.search(r"exec-timeout\s+(\d+)", lower)
    if m:
        minutes = int(m.group(1))
        if minutes == 0:
            items.append(_item("登录超时退出", "fail", "超时设为 0（永不退出）"))
        elif minutes <= 10:
            items.append(_item("登录超时退出", "pass", f"超时 {minutes} 分钟"))
        else:
            items.append(_item("登录超时退出", "fail", f"超时 {minutes} 分钟，建议不超过 10 分钟"))
    else:
        items.append(_item("登录超时退出", "unknown", "未检测到 idle-timeout/exec-timeout"))

    # 三权分立账户
    users = re.findall(r"(?:local-user|username)\s+(\S+)", lower)
    roles = set()
    for u in users:
        if any(k in u for k in ("admin", "sys")): roles.add("管理员")
        if any(k in u for k in ("audit", "log")): roles.add("审计")
        if any(k in u for k in ("oper", "user", "maint")): roles.add("操作")
    if len(roles) >= 3:
        items.append(_item("三权分立账户", "pass", f"检测到角色：{'/'.join(sorted(roles))}"))
    elif users:
        items.append(_item("三权分立账户", "fail", f"检测到 {len(users)} 个本地账户，未见完整的管理员/审计/操作三权分离"))
    else:
        items.append(_item("三权分立账户", "unknown", "未检测到本地账户配置"))

    # 默认/弱口令账户
    if re.search(r"(?:local-user|username)\s+(admin|root|default)\b.*password.*(admin|123456|password|huawei|h3c|cisco)\b", lower):
        items.append(_item("默认弱口令账户", "fail", "疑似默认账户弱口令"))
    elif users:
        items.append(_item("默认弱口令账户", "pass", "未见明显默认弱口令（密文密码无法核验强度）"))
    else:
        items.append(_item("默认弱口令账户", "unknown", "未检测到本地账户配置"))

    # NTP
    if re.search(r"ntp-service|ntp server", lower):
        items.append(_item("NTP 时间同步", "pass", "已配置 NTP"))
    else:
        items.append(_item("NTP 时间同步", "unknown", "未检测到 NTP 配置"))

    # 登录 Banner
    if re.search(r"header (login|shell)|banner (login|motd)", lower):
        items.append(_item("登录提示 Banner", "pass", "已配置 Banner"))
    else:
        items.append(_item("登录提示 Banner", "unknown", "未检测到登录 Banner"))

    return items
